# Releasing

How a release of the workspace is published to crates.io and tagged. It is done by hand, by
someone who owns the crates on crates.io; `.github/workflows/release.yml` makes the GitHub
release from the tag and has the same publication list, commented out.

crates.io versions are permanent: a version that has been published can never be published
again or deleted. Yanking (`cargo yank`) is the only undo, and it only stops new lock files from
choosing the version. Read the whole procedure before starting.

## What is published

Twenty-six crates, all at the workspace version. Dependencies come first: normal and build
dependencies, and dev-dependencies that carry a version (cargo keeps those in the published
manifest, so they must resolve on crates.io too).

1. `rtci-capture` (device-independent video/camera/screen capture: synthetic test patterns,
   pixel conversion, SIMD crop/zoom scaling, opt-in `camera` and `screen`)
2. `rtci-interceptor-derive`
3. `rtci-shared`
4. `rtci-crypto`
5. `rtci-dtls`
6. `rtci-mdns`
7. `rtci-rtcp`
8. `rtci-rtp`
9. `rtci-interceptor`
10. `rtci-media`
11. `rtci-sctp`
12. `rtci-datachannel`
13. `rtci-sdp`
14. `rtci-sframe`
15. `rtci-srtp`
16. `rtci-stun`
17. `rtci-ice`
18. `rtci-turn`
19. `rtci`
20. `rtci-c` (C11 / C++17 sans-I/O opaque-handle FFI crate, CMake & `pkg-config` bindings)
21. `rtci-audio` (sans-I/O audio pipeline: PCM frames, resampling, full-duplex AEC3/NS/AGC,
    NetEQ jitter buffer, G.711, DTMF, VAD, pure-Rust Opus, opt-in `audio-io` and `engine`)
22. `rtci-stream-driver` (its default feature `peer` depends on `rtci`; the root crate's
    dev-dependency on it has no version, so `cargo publish` drops it)
23. `rtci-simnet` (deterministic simulated network: NAT, AQM, latency/loss/jitter/duplication,
    bandwidth pacing; its optional `mock-runtime` feature depends on `rtci-stream-driver`)
24. `rtci-video` (its default feature `engine` depends on `rtci`; every codec is an opt-in
    feature, and the default build is pure Rust)
25. `rtci-whip` (sans-I/O HTTP WHIP/WHEP crate; zero engine coupling — its examples and
    integration tests stay in the repository via `include`)
26. `rtci-sfu` (sans-I/O Selective Forwarding Unit: multi-room/multi-publisher routing,
    simulcast/SVC layer switching, VP8/VP9/AV1-DD rewriting, active speaker, BWE allocator,
    and `DirectApi` cross-node cascading; depends on `rtci-whip` and `rtci-stream-driver`)

The rename commit gives every crate its `rtci` name (`docs/rename.md`) and keeps this order.
`scripts/rename-to-rtci.py` prints it and writes it into release.yml.

Not published (`publish = false`): `rtci-signal` (the examples' signalling helper; the root
crate's dev-dependency on it has no version, so `cargo publish` drops it), the fuzz crates
(`fuzz/`, `rtci-*/fuzz/`), the video interop peer (`rtci-video/interop`), the benchmark
(`benchmarks/aead-gcm`) and the test environment's peers (`scripts/test-env/peers/`). The root crate's package holds the library sources, the README
and the licence texts only (`include` in `Cargo.toml`): the examples, integration tests,
fixtures and documentation stay in the repository.

The order is what `cargo metadata` gives (`python3 scripts/rename-to-rtci.py --dry-run`
prints it). When a crate gains or loses a dependency on another crate of the workspace,
regenerate the list and update this file and release.yml.

## The version on master between releases

After a release, `master` carries the next release's version with a `-dev` pre-release suffix
as soon as it takes its first change that the released line cannot take: after 0.1.0 and the
first breaking change, `0.2.0-dev` in `[workspace.package]` and in every
`[workspace.dependencies]` requirement on a workspace crate (and in the layers peer's
`Cargo.lock`). That says to git dependents that `master` is no longer 0.1-compatible, and it is
what lets the required "Check SemVer" job pass breaking changes: cargo-semver-checks reads
`0.1.0 -> 0.2.0-dev` as a new 0.x minor line, where they are allowed. The same job's report-only
step compares with the release type forced to minor and lists every breaking change since the
last release in the run's summary ("Breaking since v0.1.0"); each one listed must have an entry
in `CHANGELOG.md` under `### Breaking changes`. The release commit sets the plain version
(`0.2.0`), nothing else about the version changes then. A crates.io package is never made from
a `-dev` version.

## 0.1.0: order of operations

The first crates.io release is also the rename of every crate to its `rtci` name and the reset
of the version line to `0.1.0` (`docs/rename.md`, which arrives with the rename script). In
this order:

1. **Every release-gating branch is merged into `master`, and `master`'s CI is green** (cargo,
   fuzz, test environment, audit).
2. **The rename commit**: `python3 scripts/rename-to-rtci.py`, then `--check` exits 0,
   `cargo check --workspace --all-targets`, `cargo fmt --all --check` and every
   `scripts/check-*.py` gate pass; one commit, which is the release's last content commit. CI
   green on it.
3. **The release commit**: `CHANGELOG.md`'s `## [Unreleased]` becomes `## [0.1.0] - <date>`
   with a new empty `## [Unreleased]` above it; `SECURITY.md` names the 0.1 line (see "Before").
   The rename already set every version to `0.1.0`.
4. **The repository rename** to `Brainwires/rtci` on GitHub, before the tag: GitHub redirects
   the old URLs (git remotes, the REST API, web links, Actions), so CI and every clone keep
   working, and from then on the links the rename commit wrote resolve: the manifests'
   `repository` (each crate's crates.io page), `cliff.toml`'s repository (the release notes'
   commit and compare links), `SECURITY.md`'s advisory link, the README's issues link.
5. **The tag** `v0.1.0` on the release commit (see "Tag and release notes" for what it starts);
   its release page and notes are made under the new name.
6. **The dry runs** of "Dry runs" from a clean checkout of the tag, under the new names.
7. **Publish** in the order above, from a machine with a crates.io login (`cargo login` with a
   token that has `publish-new` and `publish-update`). Never from CI until publishing moves
   there; never with a token in the repository. A published version's metadata cannot be
   changed, so the repository must have its new name before this step.
8. **Detach from the fork network** (GitHub support request "detach fork"), so the repository
   stands on its own and its default pull request base is no longer upstream's.

A fix needed after step 5 (the tag) is a new commit and a patch release (`0.1.1`), never a moved tag.

## Before

1. The release commit is on `master` and its CI is green (cargo, fuzz, test environment). The
   fuzz run is the release gate's (every target, `docs/oss-fuzz.md`), and the cut's capacity
   comparison is a `capacity-compare.yml` dispatch with `scope: full` (1000 gate and 100 star
   seeds; the default `quick` is for iterating, ledger row `ci-capacity-compare-quick`).
2. `CHANGELOG.md`: the `## [Unreleased]` section becomes `## [X.Y.Z] - YYYY-MM-DD`, with a new
   empty `## [Unreleased]` above it. The version in `[workspace.package]` and in every
   `[workspace.dependencies]` requirement on a workspace crate is `X.Y.Z`.
3. `SECURITY.md`'s supported-versions table names the new line if it is a new minor version.
   The performance ledger (`docs/performance.md`): every `queued` row whose branch the release
   ships becomes `master`, naming the branch it came from in its change column
   (`scripts/check-performance-ledger.py` then asks that its files and tests exist on the tree).
4. The draft-work register (`docs/conformance/draft-work.md`) is re-checked: for each entry,
   the W3C editor's draft and its `amendments.json`, the issues and PRs it names, the RFC errata
   and the datatracker; dates updated, and a default whose draft work has moved is changed (or
   the entry says why not) before the release commit (`docs/conformance/audit/RULES.md`,
   "Contradictions").
5. The key-erasure evidence inside the crypto providers is re-checked
   (`docs/conformance/audit/RULES.md`, "Key erasure inside a dependency"): for each provider
   version `scripts/check-provider-versions.py` lists, the release points cited in
   `docs/key-erasure.md` ("Inside the providers") still overwrite before freeing; the script's
   versions and the table are updated together.
6. A crates.io API token with the `publish-new` and `publish-update` scopes, given to cargo
   with `cargo login` (it stays in `~/.cargo/credentials.toml`; never commit it or put it in
   the repository's secrets until publishing moves to CI).

## Tag and release notes

On the release commit, before publishing (the crates are then packaged from the tag):

```sh
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

The tag starts `.github/workflows/release.yml`: git-cliff (`cliff.toml`) writes the release
body from the conventional commits since the previous tag (breaking changes first, then one
section per kind, each capped with a link to `CHANGELOG.md`), and the GitHub release is
created. Read the generated release, and edit its text on GitHub where a summary of the
release's main changes at the top helps; `CHANGELOG.md` stays the full record.

For a patch release, correct the generated text by hand: git-cliff files every commit whose
type carries `!` (or a `BREAKING CHANGE` footer) under "Breaking changes", and the train's
behaviour-change commits use `!` too. A patch release has no breaking change (the SemVer Check
of its pull request says so), so move those entries under the release's behaviour changes
before the page is announced. 0.2.1's page needed it.

What a tag starts:

| Workflow | On a `v*` tag | What it does |
|---|---|---|
| `release.yml` | yes (`v[0-9]*.[0-9]*.[0-9]*`, so `v0.1.0`) | git-cliff release notes, then the GitHub release with them. Its crates.io publish step is commented out: it publishes nothing. |
| `cargo.yml`, `cargo-macos.yml`, `audit.yml`, `grcov.yml`, `semver.yml`, `test-env.yml`, `bench.yml`, `fuzz.yml`, `agent-test.yml` | no | Branch pushes, pull requests or dispatch only. |

No workflow builds or uploads binaries. `semver.yml` compares later changes with the latest
tag (`cargo semver-checks --baseline-rev`).

### History

The known issues on `v0.22.0+brainwires.6`'s release page were carried into 0.1.0: the
CHANGELOG's `[0.1.0]` summary lists the ones fixed since brainwires.6 and its "Known limits" the
ones still open, and the 0.1.0 release text carries the migration table of `docs/rename.md`
("For dependents"). Later releases take their open issues from the CHANGELOG's known limits.

## Dry runs

From a clean checkout of the release commit:

```sh
# What goes into each package, and nothing large or unintended
for p in rtci-interceptor-derive rtci-shared rtci-crypto rtci-dtls rtci-mdns rtci-rtcp rtci-rtp \
         rtci-interceptor rtci-media rtci-sctp rtci-datachannel rtci-sdp rtci-sframe rtci-srtp \
         rtci-stun rtci-ice rtci-turn rtci rtci-stream-driver rtci-video; do
  cargo package --list -p "$p" > "/tmp/$p.files"
done

# Package and build every publishable crate. With several packages, cargo resolves the
# workspace's own not-yet-published crates from the packages it has just made, so this
# works before anything is on crates.io.
cargo publish --workspace --dry-run

# A crate whose workspace dependencies are already on crates.io (or that has none) can be
# checked on its own as well:
cargo publish --dry-run -p rtci-shared

# Cargo.lock is gitignored, and the dry run does not leave one in the checkout on the current
# toolchain (0.2.1: none was written). Make it explicitly before the publish, from the same
# tree, so that a check of "the lock file is there and current" has something to read:
cargo generate-lockfile
```

`cargo publish -p <crate> --dry-run` on a crate whose workspace dependencies are not yet on
crates.io fails with "no matching package named ..." (or "failed to select a version"): that is
expected before the first publish and says nothing about the crate. The dry runs must otherwise
finish without errors; warnings about example and test targets "not included in the published
package" are the root crate's `include` at work.

The version is on the wire: the engine's default STUN SOFTWARE is `rtci-ice <version>`
(`rtci-ice/src/agent/mod.rs`, `DEFAULT_SOFTWARE`), so a version change changes the size of every
STUN packet and can move capacity figures. It did at the rename (train 18) and at
0.2.0: `rtci-ice 0.2.0-dev` (18 bytes, 20 padded) became `rtci-ice 0.2.0` (14 bytes, 16 padded),
which re-drew 2931 of the instrument's 3200 rows (capacity-compare run 45690259846; every
requirement met on both sides). The release pull request re-records
`tests/fixtures/capacity-instrument-baseline.tsv` on the bumped tree (ledger row `release-0.2.0`).
0.2.1: `rtci-ice 0.2.1` is as long as `rtci-ice 0.2.0` (14 bytes), so no STUN packet changes
size. The release pull request's instrument runs A, B and C are to give rows byte-identical to
those of the train-35 head 2495e62d (runs 45927526905, 45927534365, 45927538527), with no baseline
re-record and no ledger row.
0.3.0: `rtci-ice 0.3.0` is as long as `rtci-ice 0.2.1` (14 bytes). The version was raised on the
train before the cut (train 36 round 21, ab194d61, so the SemVer Check could take the 0.x minor
bump as the breaking one), and that round's instrument runs A, B and C (46148600904,
46148606771, 46148610926) gave rows byte-identical to the rounds before it: no baseline re-record
and no ledger row. The cut commit changes only the CHANGELOG section, the README's install
snippets, FORK.md and this note.
0.4.0: `rtci-ice 0.4.0` is as long as `rtci-ice 0.3.0` (14 bytes). The version is raised in the cut
commit itself (train 37 was additive against 0.3.0, so its SemVer Check needed no earlier bump).
The baseline was re-recorded on the train (24247adf, measured on 74f8d344: runs 46266202575,
46266210610, 46266214443; merge-point rule against master: capacity-compare 46264751279). The cut
commit changes the workspace version, the CHANGELOG section, the README's install snippets, FORK.md,
the nested lock files and this note.
0.5.0: `rtci-ice 0.5.0` is as long as `rtci-ice 0.4.1` (14 bytes). The version is raised in the cut
commit itself, from 0.4.1 (train 38 was additive against 0.4.1, so its SemVer Check needed no
earlier bump). The baseline is train 37's (24247adf), not re-recorded on train 38. The cut commit
changes the workspace version, the CHANGELOG section, the README's install snippets, FORK.md, the
nested lock files and this note.
0.6.0: `rtci-ice 0.6.0` is as long as `rtci-ice 0.5.0` (14 bytes). The version is raised in the cut
commit, from 0.5.0 (train 39 breaks `rtci-stream-driver`'s API, so its SemVer Check fails until the
bump). The capacity baseline is 0.5.0's (capacity-compare 46669056159 on train 39 66720fa7 against
v0.5.0: nothing gated worse). The cut commit changes the workspace version, the CHANGELOG section,
the README's install snippets, FORK.md, the nested lock files and this note.
0.6.1: `rtci-ice 0.6.1` is as long as `rtci-ice 0.6.0` (14 bytes). A patch: train 40 adds to the
API only (SemVer Check green against 0.6.0 without a bump). The capacity baseline is 0.6.0's
(capacity-compare on the cut against v0.6.0). The cut commit changes the workspace version, the
CHANGELOG section, FORK.md, the nested lock files and this note (README install snippets stay `0.6`).
0.6.2: `rtci-ice 0.6.2` is as long as `rtci-ice 0.6.1` (14 bytes). A patch: train 40 after 0.6.1
adds to the API only (new methods, and variants of `#[non_exhaustive]` enums); the SemVer Check
runs against 0.6.1 on the release pull request. The capacity baseline is 0.6.1's (capacity-compare
on the cut against v0.6.1). The cut commit changes the workspace version, the CHANGELOG section,
FORK.md, the README's release note, the nested lock files, `docs/performance.md`'s rows of this
release and this note (README install snippets stay `0.6`).
0.6.3: `rtci-ice 0.6.3` is as long as `rtci-ice 0.6.2` (14 bytes). A patch with one engine fix (the
answerer of a new DTLS association keeps its TURN allocation until the new pair carries the call)
and no API change (one crate-private signature). The capacity baseline is 0.6.2's. The cut commit
changes the workspace version, the CHANGELOG section, FORK.md, the README's release note, the
nested lock files and this note (README install snippets stay `0.6`; no ledger row changes).
0.6.4: `rtci-ice 0.6.4` is as long as `rtci-ice 0.6.3` (14 bytes). A patch with one RTCP fix (every
regular sender report answers the latest receiver reference time, RFC 3611 section 4.5) and no API
change. Each SR compound now carries a DLRR block once the peer has sent an RRTR (a few dozen
bytes per report). The capacity baseline is 0.6.3's. The cut commit changes the same files as
0.6.3's.
0.6.5: `rtci-ice 0.6.5` is as long as `rtci-ice 0.6.4` (14 bytes). A patch: the ring provider gains
X25519MLKEM768 (new dependency `ml-kem` 0.3.4, pure Rust), so DTLS 1.3 and TURN over TLS offer the
post-quantum hybrid first on both backends; no API change beyond additions. A DTLS 1.3 ClientHello
from the ring build now carries the 1216-byte hybrid share. The capacity baseline is 0.6.4's
(capacity-compare on the cut). The cut commit changes the same files as 0.6.4's.
0.6.6: `rtci-ice 0.6.6` is as long as `rtci-ice 0.6.5` (14 bytes). A patch with additions only
(`train/0.6.6`: new methods, provided trait methods, a variant of the `#[non_exhaustive]`
`SignatureScheme`; `tlsGroup` is an accessor on `RTCStatsReport` because `RTCTransportStats` is not
`#[non_exhaustive]`); the SemVer Check runs against 0.6.5 on the release pull request. On the wire:
DTLS 1.2 and 1.3 handshakes with the default configuration are unchanged (the signature_algorithms
list is the same); a TURN-over-TLS ClientHello from the ring build gains a 32-byte X25519 key share
after the hybrid's, as the aws-lc-rs build's already had. The capacity baseline is 0.6.5's
(capacity-compare on the cut). The cut commit changes the same files as 0.6.5's.
0.6.7: `rtci-ice 0.6.7` is as long as `rtci-ice 0.6.6` (14 bytes). A patch with additions only
(`train/0.6.7`: variants of the `#[non_exhaustive]` `KeyExchangeAlgorithm`, `NamedCurve` and
`shared::Error`, new builder methods, new items in `rtci_dtls::rustls_provider`, which is now also
built with aws-lc-rs alone); the SemVer Check runs against 0.6.6 on the release pull request. On the
wire: the default DTLS 1.3 ClientHello lists SecP384r1MLKEM1024 (0x11ED) second in
supported_groups without a key share, 2 bytes more, still two datagrams at the default MTU (ring,
measured: 1422-byte body, 1472 bytes on the wire); with `with_prefer_post_quantum_1024` it carries
the SecP384r1MLKEM1024 and X25519MLKEM768 shares, 1600 bytes more (3022-byte body, 3097 on the
wire, three datagrams), and a ServerHello that takes the group is two datagrams. The default
TURN-over-TLS ClientHello also gains the 2-byte supported_groups entry; its key shares are
unchanged. DTLS 1.3 sends internal_error, not illegal_parameter, when its own side of a key
exchange fails. The capacity baseline is 0.6.6's (capacity-compare on the cut). The cut commit
changes the same files as 0.6.6's.
0.6.8: `rtci-ice 0.6.8` is as long as `rtci-ice 0.6.7` (14 bytes). A patch with additions only
(`train/0.6.8`: `MockRuntime::deterministic`, the `shared::random` module and
`shared::time::wall_clock_now`, the `deterministic` features of rtci-shared, rtci-crypto and rtci
(off by default), `DefaultInterceptorOptions::nack_interval` / `nack_initial_rtt` on the
`#[non_exhaustive]` struct); the SemVer Check runs against 0.6.7 on the release pull request.
**Publication order changed:** rtci-crypto now names rtci-shared (an optional dependency, for its
`deterministic` feature), so rtci-shared is published before rtci-crypto (the list above:
`rtci-interceptor-derive`, `rtci-shared`, `rtci-crypto`, ...; `cargo publish --workspace` orders
it by itself; one crate at a time, follow the list). **Default behaviour change, NACK:** the
generator asks for a gap on the packet that reveals it (was: at its next look, up to 100 ms
later), looks every 20 ms (was 100 ms) and assumes a 100 ms round trip until one is measured
(before, a packet was asked for again at every look until then); a retransmission is never taken
for path reordering; the responder no longer charges a retransmission sent under a target since
collapsed from, and a PLI or FIR drops the repairs still waiting for room. Expect NACKs earlier
and, before the first round-trip measurement, fewer repeats; `nack_interval` and
`nack_initial_rtt` set the two values. Reports, compound packets and per-stream interceptor work
now go in SSRC order (ordered maps) instead of hash order. The capacity baseline is 0.6.7's
(capacity-compare on the cut). The cut commit changes the same files as 0.6.7's.
0.7.0: `rtci-ice 0.7.0` (14 bytes, 16 padded) has the same padded STUN SOFTWARE wire length as
`rtci-ice 0.6.13` (15 bytes, 16 padded), shrinking 4 bytes from `0.7.0-dev` (18 bytes, 20 padded).
A minor release with breaking API changes (`MediaStreamTrackId` `Arc<str>` newtype,
`remote_bitrate_limit` moved to `rtci-interceptor` with re-export, inline `Header::extensions`,
inline `Packet::chunks`), engine/protocol/driver performance architecture across M0–M5 (5-run
interleaved A/B run `48407346509`, 20/20 metrics improved vs `v0.6.13`, 0 regressions,
`benches/accepted-regressions.toml` empty; full `capacity-compare.yml` run `48407354538` holds
across 1,000 gate + 100 star seeds). Publication order is unchanged (20 crates). The cut commit
changes the workspace version (`0.7.0-dev` → `0.7.0`), the CHANGELOG `[0.7.0]` section, README
install snippets (`0.6` → `0.7`), `FORK.md`, nested lock files, and this note.
1.0.0: `rtci-ice 1.0.0` (14 bytes, 16 padded) has the exact same STUN SOFTWARE wire length as
`rtci-ice 0.9.0` (14 bytes, 16 padded), so no STUN packet changes size and no capacity baseline
re-record is required (`capacity-compare.yml` run `49334761900` on `8fb245675` vs `988222437`:
3/3 green, merge-point rule holds). Zero breaking API changes relative to `0.9.0`; all 26
published crates are unified at `1.0.0` (including `rtci-video`, returning from `0.9.1` to
`version.workspace = true`). The cut commit updates the workspace version, nested lock files,
`BENCHMARK.md`, `docs/performance.md`, `CHANGELOG.md`, `SECURITY.md`, `docs/stability.md`,
`docs/migration-0.9-to-1.0.md`, `README.md`, `FORK.md`, and this note.

## Publish

Either the whole workspace in one command, in dependency order, stopping at the first failure:

```sh
cargo publish --workspace
```

or one crate at a time, in the order above:

```sh
cargo publish -p rtci-interceptor-derive
cargo publish -p rtci-shared
# ... every crate of the list, in order ...
cargo publish -p rtci
```

A script that checks the release commit before publishing (the 0.2.1 kit's checks that the
commit is the tag's, on `origin/master`'s first-parent line, with a clean tree and a current
lock file) must not test membership with `git rev-list --first-parent origin/master | grep -q
<sha>` under `set -o pipefail`: `grep -q` exits at the first match, `rev-list` is then killed by
SIGPIPE, and the pipeline fails although the commit is there. That refused the real v0.2.1
commit, master's tip. Take the list whole first, then search it:

```sh
fp=$(git rev-list --first-parent origin/master) || exit 1
grep -qx "$sha" <<<"$fp" || { echo "$sha is not on origin/master's first-parent line"; exit 1; }
```

`cargo publish` returns only once the crate is in the crates.io index (it waits up to
`publish.timeout`, 60 seconds by default), so the next crate resolves it. If it reports a
timeout while waiting, the crate is published: wait a minute and go on with the next one.
crates.io limits how fast new crate names can be published; a `429 Too Many Requests` answer
names when to retry. Wait that long and publish the same crate again (nothing was published).

## When a publish fails midway

Nothing is rolled back: the crates already published stay published.

- **The failing crate was not uploaded** (verification failed, a network error, a rate limit):
  fix the cause if there is one, commit it, and continue the list from that crate. The crates
  published before were packaged from the earlier commit; that is fine as long as the fix does
  not change them. If it does change one of them, that crate needs a new patch version
  (`X.Y.Z+1`) published after the fix.
- **A crate was published broken** (wrong contents, a missing feature, a bad dependency
  requirement): it cannot be replaced. Yank it (`cargo yank --version X.Y.Z -p <crate>`), fix
  the cause, raise that crate's version to the next patch, publish it, and carry on. Dependents
  with the requirement `X.Y` accept the patch release without a change. Note the yank in
  `CHANGELOG.md`.
- Never re-tag or move a tag to describe a different commit.

## After publishing

- **docs.rs**: every crate's build at `https://docs.rs/crate/<name>/<version>/builds` passed,
  with the features its `[package.metadata.docs.rs]` names. A failed build is retried from the
  docs.rs page once the cause is fixed in a new patch release.
- **Yanking**: a version published broken is yanked, `cargo yank --version <v> -p <name>`
  (undo: `--undo`), and replaced by a patch release; see "When a publish fails midway". A
  yank never deletes: existing lock files keep resolving it. Record it in `CHANGELOG.md`.
- **The rename, for dependents**: announce the `rtci` crates with the migration table of
  `docs/rename.md` ("For dependents": crate names and versions, `use` paths, feature
  references, `RUST_LOG` targets, or a `package =` rename on the dependent's side) in the
  GitHub release text and to the known downstream dependents. Their git
  dependencies on the old repository URL keep working through GitHub's redirect, but should
  move to the crates.io release.
- **The repository**: the rename and the detach of steps 4 and 8 are done; check that the
  README's links and `SECURITY.md` name the new repository.
