# AES conformance vectors

The repository-local v1 vectors are rooted at:

```text
telex/v1/telex-cts.v1.json
```

The repository-local Film v1 candidate is rooted separately at:

```text
film/v1/film-cts.v1.json
```

The transport-neutral AES event candidate is rooted separately at:

```text
aes/v1/aes-events-cts.v1.json
```

It keeps portable records independent of Telex framing. Both local manifests
are mutable `-dev` targets; neither may be cited as an immutable external
snapshot.

JSON is only the language-neutral manifest envelope. Each `input.telex` value
contains the actual Telex representation under test. The manifest and each
suite bind those vectors to portable contract `aes.events.v1`; `format_version`
continues to identify Telex encoding version `1` independently.

An optional `input.limits` object supplies normalized effective integer limits
to the harness using the canonical snake-case counter names. It is trusted test
configuration, not Telex stream metadata, and unspecified counters retain the
published implementation defaults.

Event and profile expectations derive from
`specifications/aes.events.md`. Telex syntax and canonical-byte expectations
derive from `specifications/telex.aes.md`.

The separate mutable AES integrity candidate is rooted at:

```text
integrity/v1/aes-integrity-cts.v1.json
```

Its vectors derive from `specifications/aes.integrity.md` and compare
transport-independent logical bytes, SHA-256 digests, ordering and provenance
policies, scope, and signature-context input. It is not part of either
published snapshot 0.1 and does not change those stable external targets.

The separate mutable Assignment Event Transaction candidate is rooted at:

```text
transactions/v1/aes-transaction-cts.v1.json
```

It covers the transport-neutral transaction body and logical envelope,
exact-order transaction integrity, support-versus-authority gating, and the
initial narrow ASP scalar-value replacement application. It does not change
Telex v1 framing or enable bare-stream, Wire, or CLI mutation ingress.

The separate mutable exact-source provenance candidate is rooted at:

```text
provenance/v1/aes-provenance-cts.v1.json
```

It verifies record-local origins and UTF-8 byte ranges against exact retained
artifacts, distinguishes unavailable evidence from invalid evidence, and gates
the source-backed preparation contract. It is not a published immutable CTS
snapshot.

The [`film.aes` v1 specification](../specifications/film.aes.md) is a normative
draft working copy. Its mutable `0.1.0-dev` CTS contains language-neutral
vectors for framing and canonicalization, records and Telex transcoding, and
resource limits. Exact Film bytes use contiguous lowercase hexadecimal inside
the JSON test envelope. The local lane checks the assigned kind codes and
separates Film syntax and canonicality failures from transport-neutral AES
diagnostics. The shared tagged-node Film fixtures also check explicit
rejection of the retired codes `0x14` and `0x15`.

The local Film candidate carries no `snapshot_id` or `spec_snapshot_id` and
remains a development target alongside the shared tagged-node manifests.
The immutable shared `film-cts-v1-snapshot-0.4` has 128 vectors. At the
historical provider pin below, Rust qualified for all operations and
JavaScript qualified for 103 decode operations and verified 13 canonical
producer fixtures. AES events 0.2 (48 vectors) and Telex 0.2 (61) accompany
Film 0.4. These published snapshots require datatype descriptors as generics
and retain exact numeric clarifiers. Film 0.4 uses the shared AES logical
generic-depth measurement, under which `list<int>` fits a maximum of zero.
The local candidate counts the first argument list as one level. Its default
maximum is two. A maximum of zero permits only nongeneric descriptors.

The manifest separates:

- syntax and canonicalization;
- event-local AES validation;
- complete versus partial stream validation;
- complete-profile reference-target integrity and partial dangling references;
- explicit AEON document projection and header-plane validation;
- optional record-local origin and non-empty span validation;
- WTC anchor/reference preservation and consumer-authority boundaries; and
- inclusive at-limit and rejecting one-over-limit behavior for every Telex v1
  format counter and every shared AES structural counter applied at Telex
  ingress.

Syntax vectors also distinguish canonical empty-stream EOF, tolerant Unicode
escape spelling, bare CR, raw LF framing, and exact field-name segment grammar.
They also verify compact datatype expansion, recursive generics, ordered tagged
clarifiers, duplicate preservation, and numeric payload precision.
Source-backed digest, byte-bound, and UTF-8 boundary audits require the external
artifact and are therefore outside the local Telex vector operations.

Portable tests assert stable error or diagnostic codes rather than matching
implementation-specific prose. Semantic `diagnostic_codes` are compared as a
multiset: diagnostic order is not part of AES conformance. Record numbers in
diagnostics are zero-based, matching event sequence indexes; syntax line
numbers are one-based for editors and command-line diagnostics.

An implementation adopting these vectors must support the operation named by
each test:

- `parse`: return version, effective profile, whether it was explicit,
  optional projection and its explicitness, canonicality, and decoded records;
- `canonicalize`: return canonical Telex text without reordering events; or
- `validate`: return the effective profile and semantic diagnostic codes.

Film suites additionally use:

- `decode`: accept exact `film_hex`, return logical stream context and records,
  or a stable Film error; failures after Film decoding identify the AES stage
  and retain its diagnostic codes without prescribing a host-language wrapper;
- `encode`: produce exact canonical `film_hex` from one logical stream under
  the supplied effective limits; and
- `transcode`: convert canonical Telex directly to exact Film bytes and back
  without reconstructing AEON source.

Run the mutable Film manifest checks, independent JavaScript decoder, and
selected Rust reference together with:

```bash
npm run test:film
```

The JavaScript incremental suite exercises every split point for each positive
Film fixture and each new logical-depth negative, byte-at-a-time delivery,
incomplete-versus-final transitions, exact resource-counter observations,
and deterministic arbitrary-byte and nested-datatype mutations. The Rust
coverage-guided target seeds itself from all Film byte fixtures in this mutable
CTS and exercises both borrowed physical and validated owned decoding:

```bash
npm run fuzz:film
```

Generated corpora and artifacts remain implementation-local. Any minimized
input that establishes a protocol defect should be promoted into this
language-neutral candidate before a snapshot is frozen.

The 111 integrated Telex vectors remain their mutable development candidate. The
candidate uses a `-dev` version and carries no `snapshot_id` or
`spec_snapshot_id`. A repository commit identifies an exact development state,
but external conformance claims must not treat this working path as stable.

The first stable shared publication separates the owning contracts:

- `aes-events-cts-v1-snapshot-0.1` contains 38 transport-neutral event and
  profile-validation vectors;
- `telex-cts-v1-snapshot-0.1` contains 50 Telex syntax, canonicalization, and
  format-limit vectors.

Both manifests live in `aeonite-cts`, pin a SHA-256 digest for every suite, and
were passed by the historical JavaScript and Rust implementations. Later candidate
changes stay here or enter a newer shared snapshot; the published identifiers
and their suite bytes are not changed.

[`cts-claims.json`](cts-claims.json) records the published provider coverage
at `f90ee2dea2d06b99ccadd96df716c2c27b203c21`. An `operations` list narrows
the claim to the named operations. CI exercises the shared commands in that
historical checkout. Use its released manifests to check claim metadata, and
an `aeonite-cts` checkout with the tagged-node manifests for the development
commands.

```bash
AEONITE_CTS_ROOT=/path/to/aeonite-cts/cts npm run validate:cts-claims
npm run test:conformance:tagged-node
npm run test:conformance:rust:tagged-node
```

Without `AEONITE_CTS_ROOT`, these commands look for the standard Aeonite family
sibling layout. CI also runs both published shared targets with the exact historical provider. The default `npm test` and `npm run test:rust` commands use only
the mutable vectors in this repository, so a standalone clone remains
independently testable.

The Telex vectors test portable record and event-profile behavior. They do not
assert byte-for-byte reconstruction of an originating AEON document; exact
source fidelity requires the separately retained artifact identified by
provenance.

## Opt-in header and prose development lanes

The `development` section of `cts-claims.json` selects `cts.protocol.v2`,
the C3 targets and the versions in this checkout. The top-level v1 claims
continue to belong to the historical checkout at `source_revision`.
Use CTS `5f76945c5929a312e8d2ee7d4a071c674c9d9132` with
`AEONITE_CTS_ROOT` pointing to its `cts` directory and set
`AEONITE_SPECS_ROOT` to specs `6ff3df3916ccb33beb8ad2a57982e69283674c77`.

```sh
cargo build --locked --manifest-path implementations/rust/Cargo.toml --example header_prose_cts
npm run validate:cts-claims
python3 -B "$AEONITE_CTS_ROOT/../runners/run_downstream.py" --lane telex --specs-root "$AEONITE_SPECS_ROOT" --sut node scripts/header-prose-cts.mjs
```

Use `events`, `telex` or `film` and the commands in the claim file for the
JavaScript reference and Rust provider. Each passed 59, 50 and 53 cases
respectively. Both offer document and body projections, read and write,
and chunked carrier input. The Rust `v2::Reader` buffers a bounded frame
through `finish`. A frame must pass both physical and logical validation.
The 16 structural AES integrity checks run separately from GP source coverage.

Choose `aes_telex::v2` in Rust and pass `Nodes::Indexed` or `Nodes::Tagged`
explicitly. In JavaScript pass `{ version: 2, nodes: 'indexed' }` or
`{ version: 2, nodes: 'tagged' }` to the carrier API. Select the node model
with the application binding. Never infer it from the first record. Use
`TelexReader` or `IncrementalFilmDecoder` for split input. The existing
version 1 APIs reject prose.

## Header and prose snapshot candidates

The JavaScript and Rust CTS adapters accept scoped parser, diagnostic, encoder,
decoder and transcoding requests. Select these cases explicitly from a CTS
checkout containing the candidate manifests, with `AEONITE_CTS_ROOT` pointing
to its `cts` directory. Set `AEONITE_SPECS_ROOT` to the checkout identified by
`specification_revision` in that checkout's
`cts/header-prose/snapshots/1/index.json`. The reviewed M2.2.3 candidates use
`d1ca963f2b39622c6ac96543c4f8c3d8791eeae1`.

```sh
python3 -B "$AEONITE_CTS_ROOT/../runners/run_downstream.py" --lane events --snapshot aes-events-cts-v1-snapshot-0.3 --specs-root "$AEONITE_SPECS_ROOT" --sut node scripts/header-prose-cts.mjs
python3 -B "$AEONITE_CTS_ROOT/../runners/run_downstream.py" --lane telex --snapshot telex-cts-v1-snapshot-0.3 --specs-root "$AEONITE_SPECS_ROOT" --sut node scripts/header-prose-cts.mjs
python3 -B "$AEONITE_CTS_ROOT/../runners/run_downstream.py" --lane film --snapshot film-cts-v1-snapshot-0.5 --specs-root "$AEONITE_SPECS_ROOT" --sut node scripts/header-prose-cts.mjs
```

The `diagnostics` operation reports successful observation separately from
the event stream's validity. It retains the effective profile and sorted
diagnostic codes, including repeats. Telex parser cases check canonical
spelling and explicit context. Film observations distinguish physical errors
from AES validation, with offsets and components where selected. These
candidate commands leave the existing claim sets unchanged. For Rust, build the
adapter with the Cargo command above and replace `node scripts/header-prose-cts.mjs`
after `--sut` with `implementations/rust/target/debug/examples/header_prose_cts`.
Both adapters cover 149 Events, 145 Telex and 224 Film candidate cases.
