# Releasing

This repository publishes the Rust reference implementation as
[`altopelago-aes-telex`](https://crates.io/crates/altopelago-aes-telex). The
repository-root npm package remains private; the public npm implementation
package, `@altopelago/aeon-aes`, is released from the
[`AltoPelago/aeon`](https://github.com/AltoPelago/aeon) workspace.

Package versions are independent of the AES event-contract, Telex wire-format,
Film wire-format, and CTS snapshot versions. See [VERSIONING.md](./VERSIONING.md).

## 0.6.0-rc.1 Rust provider preparation

Use Rust 1.93.1 and run `npm run package:rust` from a clean checkout.
Stage the resulting crate by checksum in an isolated Cargo registry.
Use the [paired CTS inputs](https://github.com/aeonite-org/aeonite-cts/blob/23a880ddbee5c43a562585a6753ad7ec13b80fd9/docs/protocol/v2/snapshots.md)
with the pinned specification revision. The JavaScript package stays
private. Keep historical claims tied to the original source revision.

Build a clean external consumer with the exact dependency
`altopelago-aes-telex = "=0.6.0-rc.1"`. Check the resolved source and checksum
in its lockfile. Run the registry smoke program in the Rust publish workflow.
Build the CTS example and its support module outside the checkout against
that same registry dependency. Follow the [snapshot commands](conformance/README.md#header-and-prose-snapshot-candidates)
for each provider. Require 149 Events, 145 Telex and 224 Film matches
with zero skips per provider. Measure the 20 structural integrity cases
separately from the GP checks. Cross-read both directions before adoption.

Select the node model and wire edition explicitly. Do not enable durable
writers or issue declarations from this rehearsal. After approval, repeat
the checks against the actual registry artifact before downstream release.

Verify the canonical document mapping with both Telex and Film. The ordinary
decoder, path arena and candidate codecs must agree on plane-relative member
names. Check the literal `aeon:` case as well as a shared header and body
address. Keep immutable CTS selections tied to their original providers.

## 0.5.0 Rust Telex header cutover

This release changes ordinary Rust Telex validation to the canonical v1 header
mapping. Keep the existing immutable CTS claim set: it does not assert the new
AEON source projection. The signed-tag workflow must pass the revised-header
registry-consumer check before Rust AEON adopts the published crate. The 0.5.0 gate
covered Telex. After the reviewed release PR merges and
main checks pass, publish from a signed annotated `aes-telex/v0.5.0` tag on
the exact checked main commit. Confirm the registry artifact and clean-consumer
job before updating downstream dependencies.

## 0.4.0 stable preparation

The exact 0.4.0-rc.1 registry release qualified the revised node model.
Stable preparation retains the frozen CTS selections, experimental claim
status and compatibility boundaries. After independent review and merge,
publish from checked main using signed tags `aes-telex/v0.4.0`, then verify the exact
stable artifacts in clean registry consumers before downstream adoption.

## 0.4.0-rc.1 candidate preparation

The candidate uses the intrinsic tagged-node carrier and direct indexed content.
The older node-head carrier requires migration. AES-events, Telex and Film
retain their v1 identifiers under the frozen node model specification.

The Rust and private JavaScript references run the frozen experimental
AES-events (9), Telex (3) and Film (11) cases from CTS revision
`62f077d40f4658b1870e2bec3b1bdc078d9bc829`. The signed-tag workflow repeats
the Rust frozen checks before packaging. Historical public claims in
`conformance/cts-claims.json` are tested against the published-contract source
`f90ee2dea2d06b99ccadd96df716c2c27b203c21`.
The Film durable-writer gate remains in force.

After review and merge, use the signed `aes-telex/v0.4.0-rc.1` tag workflow.
Verify the resulting exact registry artifact with a clean consumer before
adopting it downstream.

## Historical 0.3.2 stable preparation

The 0.3.2-rc.1 provider is published, registry verified and accepted in the
selected AEON 0.17.0 RC3 combination. Stable 0.3.2 changes release metadata only;
the merged empty ordinary-member/attribute fix, wire versions, API, limits and
claim statuses are unchanged. Complete independent stable-delta QA, required
source/CTS/package/main checks and actual stable registry consumers before adoption.

Version 0.3.2 was published through the signed `aes-telex/v0.3.2` checked-main
tag workflow. The prior 0.3.1 declaration below is historical.

## Rust compatibility declaration

The prepared `altopelago-aes-telex` 0.3.1 package supports:

- `aes.events.v1`, including the complete and partial v1 profiles;
- `telex.aes=1` parsing, canonicalization, encoding, and validation;
- the immutable `aes-events-cts-v1-snapshot-0.2` and
  `telex-cts-v1-snapshot-0.2` targets; and
- the Film v1 reader, writer, and transcoder surfaces claimed in
  `film-cts-v1-snapshot-0.4`.

These source claims are not publication: existing registry artifacts and their
historical CTS claims remain unchanged. Type-only generic arguments retain
numeric values only in clarifiers. Film uses the same logical generic-depth
measurement as AES and Telex, including permitting `list<int>` at a maximum of
zero. Version 0.3.1 is a patch-only correctness release over published 0.3.0;
it adds no public API or wire-format feature. Publish 0.3.1 before updating
downstream registry dependencies. Local path consumers must also update their
version requirement when adopting the release checkout. Do not republish or
retag the existing 0.3.0 artifacts.

Film's durable-writer gate remains in force. Publishing the crate does not make
the Film writer suitable for durable interchange. Candidate B and Candidate C
remain explicitly experimental comparison surfaces.

## crates.io trusted publisher

The crates.io trusted publisher for `altopelago-aes-telex` must use:

- GitHub owner: `AltoPelago`
- repository: `aes`
- workflow: `rust-publish.yml`
- environment: `crates-io`

Protect the `crates-io` GitHub environment with an appropriate reviewer. The
workflow uses crates.io OIDC and does not require a long-lived registry token.
Manual workflow dispatch verifies and packages the crate but never publishes.

## Rust release checklist

1. Ensure the corresponding canonical specifications are on
   `aeonite-org/aeonite-specs` main.
2. Ensure the claimed immutable snapshots are on `aeonite-org/aeonite-cts`
   main.
3. Update the Rust manifest version, `implementations/rust/Cargo.lock`, the Rust
   fuzz lockfile, crate installation example, and changelog in one reviewed pull
   request. Advance the Rust CTS claim-set version only when the new package
   qualifies for that published baseline. The fuzz package stays private at
   `0.0.0`; only its local provider lock entry advances.
4. Run `npm run public:check` with `AEONITE_CTS_ROOT` pointing to that CTS
   checkout and `AES_HISTORICAL_PROVIDER_ROOT` pointing to the pinned provider
   checkout above. The full check requires both for historical claim attribution.
5. Run `npm run package:rust` and inspect the packaged file list. Only the Rust
   sources, crate README, license, and Cargo metadata should ship.
6. Merge the reviewed release commit to `main` and wait for GitHub Actions to
   pass.
7. Create a signed annotated tag named `aes-telex/vX.Y.Z` on that exact main
   commit and push the tag.
8. Approve the protected `crates-io` environment deployment. The tag workflow
   verifies the tag, publishes the crate, and runs a clean registry-consumer
   smoke test.
9. Confirm the version on crates.io and docs.rs before releasing any downstream
   package that depends on it. The clean registry-consumer job must pass both
   basic Telex parsing and Film logical-depth round-trip/rejection checks
   against that exact published version, not a sibling path dependency.

Do not publish the crate directly from a developer machine. The signed-tag
workflow is the release path and the record of what was published.

## Repository boundary

The repository-root `package.json` must retain `private: true`. Normative
specifications and immutable CTS snapshots are released from their authority
repositories, not from this repository.
