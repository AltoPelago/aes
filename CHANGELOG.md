# Changelog

Notable changes to the public AES reference repository are documented here.
Contract versions, CTS snapshots, and implementation/package versions remain
independent as described in [VERSIONING.md](./VERSIONING.md).

## 0.6.0-rc.1 - 2027-01-01

- Stage the Rust provider for revised AEON headers and prose. Use the
  explicit `v2` API for Events, Telex 2 and Film 2. Select indexed or tagged
  nodes at the binding. Preserve header and payload addresses independently,
  including literal `aeon:` prefixes, and retain prose and omitted datatypes.
- Film readers now use plane-relative header names. Review historical data
  with its original readers before migrating. Keep v1 carrier selection
  explicit and reject mismatched editions.
- Retain the private JavaScript reference and historical claim pins.
  The new snapshot runs are release checks only.

## 0.5.0 - 2026-12-22

- Switch ordinary Rust Telex validation and writing to the revised v1 header
  mapping. `header=$.poem` names the `poem` header member; quoted
  `header=$.["aeon:poem"]` names a distinct literal member. Explicitly pinned
  legacy reads remain available through `header_cutover`. Ordinary Film keeps
  its existing mapping in this release.
- Keep the AES events, Telex and Film wire identifiers and existing immutable
  CTS claims unchanged. The mapping change requires downstream Rust AEON to
  update its source projection before adopting this crate version.

## 0.4.1 - 2026-12-01

- Accept a present empty intrinsic tag on a node in AES, Telex and Film. A
  named node still requires its tag to equal the decoded key. Prepare the Rust
  provider for AEON 0.18.1.

## 0.4.0 - 2026-11-30

Prepare stable package metadata from the verified 0.4.0-rc.1 release.
The frozen experimental CTS selections and supported runtime scope are
unchanged. Stable registry acceptance follows signed publication.

## 0.4.0-rc.1 - 2026-11-30

### Revised node model provider candidate

- Tagged nodes carry intrinsic names and tags, direct indexed children, and
  their own attributes through AES events, Telex and Film. Legacy node-head
  carriers require migration before using this candidate.
- The Rust package and private JavaScript reference run the frozen experimental
  AES-events, Telex and Film snapshots. Published baseline claims stay with the
  historical provider. The Film durable-writer gate remains in force.

## 0.3.2 - 2026-11-25

### Stable provider preparation

- Advance the accepted 0.3.2-rc.1 provider to stable metadata for AEON 0.17.0.
  The ordinary empty-member/attribute fix, duplicate rejection, Telex/Film
  behavior, APIs, wire versions, limits and CTS claim statuses are unchanged.
- RC registry/combined consumers are accepted. Independent stable-delta QA,
  required owning checks/merge, signed checked-main publication and exact stable
  registry consumers remain required; preparation does not establish publication.
- The root npm package stays private. Film's durable-writer gate remains in force;
  no broader interchange or performance qualification is introduced.

## 0.3.2-rc.1 - 2026-11-23

### Coordinated provider preparation

- Prepare the merged ordinary empty-member/attribute canonical-path fix for
  registry consumers. Published0.3.1 rejects empty members even though newer
  sibling source accepts them; the0.17.0 integration requires actual provider
  artifacts and updated release-workflow pins.
- Keep JavaScript/Rust behavior aligned for `$.[""]` and `$.[""].@.[""]`,
  root distinction, quoted-key rendering, duplicate rejection and Telex/Film
  transport. No nonempty-path/value/tag/API or limit change is introduced by
  this preparation; the underlying source fix was already merged.
- Bump only the Rust provider metadata, local/fuzz lock entries and implementation
  claim version. Existing claim statuses and immutable CTS snapshots remain.
  The root npm package stays private; the npm AES implementation ships from AEON.
- Independent behavior/resource QA and required source/package/main/registry
  consumer gates remain pending. This RC does not establish stable publication,
  broad performance qualification or Film durable-interchange support.

## Earlier development checkpoint (historical)

### Changed

- Portable AES paths accept empty quoted member and attribute names, including
  `$.[""]` and `$.[""].@.[""]`, in JavaScript and Rust. Empty members remain
  distinct from root and retain ordinary duplicate-address checks. Authority
  specification/CTS transition and release qualification remain pending.

## 0.3.1 - 2026-10-17

### Fixed

- Align Film reader and writer generic-depth accounting with AES and Telex:
  only generic-bearing descriptor levels contribute, so `list<int>` fits a
  maximum of zero. Readers reject over-limit non-leaf descriptors after their
  bounded name/count inspection and before generic allocation or descent.
  Independent byte, argument, clarifier, component and malformed-input guards
  remain in force.
- Advance the Film claim from snapshot 0.3 to immutable
  `film-cts-v1-snapshot-0.4` (128 operations), preserving historical snapshots.
  Cover logical depth boundaries, siblings, clarified leaves, early rejection,
  incremental split failures and borrowed/owned Rust diagnostic parity.
- Extend the clean published-consumer smoke test to exercise depth-zero Film
  round trips, clarified leaves and over-limit rejection from the exact
  registry package.

### Compatibility

- Prepare `altopelago-aes-telex` 0.3.1 as a patch-only correctness release over
  published 0.3.0. There is no new public API, wire/tag change, consumer-limit
  change, or durable-writer enablement. AES and Telex CTS claims remain 0.2.
- Preparation is not publication. Publish the reviewed signed
  `aes-telex/v0.3.1` release before downstream registry consumers adopt it;
  existing 0.3.0 artifacts and their historical CTS claims remain unchanged.

## 0.3.0 - 2026-10-17

### Breaking

- Release `altopelago-aes-telex` 0.3.0 for type-only generic arguments. AES
  validators, Telex parsers and writers, and validated Film readers/writers
  reject literal generics, including nested occurrences. Put numeric
  parameters in clarifiers, for example `custom[2]` instead of a bare `2`.
  Exact numeric clarifier strings are unchanged.
- Adopt `aes-events-cts-v1-snapshot-0.2`, `telex-cts-v1-snapshot-0.2`, and
  `film-cts-v1-snapshot-0.3`. Historical CTS snapshots retain their old
  expectations; these sources no longer claim the superseded Telex/Film
  targets. The wire versions, Film tags, and assigned kind codes are unchanged.

### Compatibility

- Historical Film generic tag `02` remains recognizable during provisional
  physical decoding, but never represents a valid completed AES record.
  Rust retains `GenericArgument::NumberLiteral` for that unvalidated data;
  validated encoders reject it before emitting bytes. The structural Rust
  descriptor renderer is not an acceptance or validation API.
- Published 0.3.0 retains the historical physical descriptor-depth accounting
  in Film. The logical-depth correction belongs to 0.3.1, not this release.
  Film writers remain behind the separate durable-interchange gate.

## 0.2.0 - 2026-10-02

### Added

- Added `SymbolicLiteral` as a distinct value-bearing AES kind with decoded
  string payload transport in Telex and typed JavaScript/Rust event APIs.
- Added the `film.aes` v1 normative draft, table-free Rust Candidate A
  prototype, stateful address-compression comparator, safety vectors, and
  reproducible layout benchmarks while retaining the durable-writer gate.
- Added a mutable Film v1 CTS, initially with 68 vectors, for framing,
  canonical bytes, all kind codes, record features, Telex equivalence,
  truncation, diagnostics, and Film-local and shared AES resource limits, with
  a Rust candidate harness.
- Added an independent JavaScript Film v1 decoder with provisional physical and
  validated owned-result surfaces. It passes all 68 direct decode vectors and
  the three canonical Film producer fixtures without invoking Rust or parsing
  Telex in the decoder.
- Established the public AES repository authority, governance, contribution,
  security, versioning, and release boundaries.
- Added independently testable JavaScript and Rust reference implementations
  for `telex.aes=1` and `aes.events.v1`.
- Added mutable local development vectors plus runners for the immutable
  `aes-events-cts-v1-snapshot-0.1`, `telex-cts-v1-snapshot-0.1`, and
  `film-cts-v1-snapshot-0.1` targets.
- Added repository CI, dependency review, Rust advisory scanning, Dependabot,
  issue templates, and local-path hygiene checks.

### Changed

- Advanced the symbol-capable Film contract and shared conformance target to
  immutable snapshot `0.2`, preserving snapshot `0.1` unchanged.
- Released the Rust reference crate as `altopelago-aes-telex` `0.2.0` for
  coordinated symbol-capable AEON builds.
- Appended the Film mapping for `SymbolicLiteral` at kind code `0x18`, leaving
  all existing Film kind codes unchanged.
- Replaced the experimental Candidate B decode wrapper with a direct general
  decoder covering all Film fields, limits, prefix canonicality, diagnostics,
  and complete AES validation; retained the wrapper as an explicit benchmark
  baseline and added Candidate B to the bounded fuzz target.
- Added experimental checkpointed Film Candidate C with mandatory 256-record
  absolute addresses, checkpoint indexing and block recovery, a general compact
  typed owned result, native portable-AES validation without `TelexRecord`
  materialization, an opt-in cached-path evidence experiment, and a shared
  transient path-arena validation experiment available to both Film v1 and
  Candidate C, with diagnostic-equivalence tests, full-field round trips,
  resource bounds, and fuzz coverage. Its direct
  decoder reuses the active body and header address buffers during prefix
  reconstruction instead of allocating one buffer per record.
- Promoted the audited Film v1 wire contract and 72-vector candidate to
  immutable specification and CTS snapshot `0.1` authorities. JavaScript now
  records a scoped `decode` claim, while Rust claims all Film operations.
- Expanded the mutable Film CTS to 72 vectors and fixed cross-host precedence
  so active byte and AES count limits are applied before host-size conversion;
  incremental decoding now also releases fully consumed caller buffers.
- Added explicit incremental JavaScript Film states for incomplete input,
  provisional records, and final validated completion; added exhaustive
  positive-fixture chunk divisions, deterministic malformed-input regression
  fuzzing, and a CTS-seeded Rust libFuzzer/AddressSanitizer target with a
  scheduled workflow.
- Refactored the selected Rust Film draft implementation behind
  specification-shaped encode, borrowed-decode, validated owned-decode, and
  Telex-transcoding APIs; retained Candidate A names as temporary local
  compatibility aliases.
- Promoted the pre-publication AES and Telex identifiers to their v1 contract
  lines across reference implementations, examples, policies, and working
  documentation.
- Made the default test suites independent of the surrounding local repository
  layout while retaining explicit shared-CTS verification.

### Security

- Kept resource-limit enforcement, provenance verification, canonical logical
  bytes, and transaction inspection in the public regression surface.
- Kept the repository-root npm reference package private while publishing the
  Rust implementation through a signed-tag, protected-environment, crates.io
  trusted-publisher workflow.
