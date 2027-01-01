# Rust Telex reference implementation

## 0.6.0-rc.1 candidate

Use the `v2` module for revised Events, Telex 2 and Film 2. Set
`v2::Nodes::Tagged` or `v2::Nodes::Indexed` to match the application
binding. Choose `aeon.document.v1` when the header matters. A partial
body alone cannot establish header absence. A prose literal requires a
v2-capable reader and writer. A version mismatch must stop the exchange.

## Earlier Telex release

Version 0.5.0 switches ordinary Rust Telex validation to the revised v1
header mapping. `header=$.poem` names the `poem` header member; the former
`header=$.["aeon:poem"]` spelling names a distinct literal member under this
mapping. Explicitly pinned legacy readers remain available for old carriers.
In this checkout all Film decoders use the same revised header mapping.
Node records require a tag and attach content directly at indexed paths.

To use the published 0.5.0 crate, pin the exact version below.

```bash
cargo add altopelago-aes-telex@=0.5.0
```

The package name is `altopelago-aes-telex`; Rust code imports its library as
`aes_telex`.

Its decoded records expose a base-name `datatype`, recursive ordered
`generics`, and ordered tagged `clarifiers`. The codec combines those values
into one compact Telex `datatype=` line. Generic arguments must be recursive
datatype descriptors; numeric values belong in clarifiers and remain exact
strings. `custom<1.0>` is invalid, while `list<custom[1.0]>` is valid.

The historical published provider covers AES events 0.2, Telex 0.2, and Film
0.4. Version 0.4.0 uses the frozen tagged-node snapshots. Historical Film
numeric-generic tag `02` can still appear in
unvalidated physical views, but completed validation and validated writers
reject it. `GenericArgument::NumberLiteral` and the structural descriptor
renderer do not establish acceptance of a record. Film now uses shared AES
logical generic depth. The candidate counts `list<int>` as one level. Leaf descriptor
frames and clarifiers add no generic-bearing level. Readers reject an
over-limit generic-bearing level before allocating or traversing its arguments.
The shared logical-depth behavior was introduced in provider version 0.3.1.
`TelexLimits::default()` exposes the published AltoPelago Telex limits. The
existing parse, encode, canonicalize, and validate functions use those defaults;
their `*_with_limits` variants accept an already normalized `TelexLimits`
value. Limits-file parsing and inheritance remain the caller's trusted
configuration concern. Bounds cover encoded input and line bytes, fields,
events, cumulative decoded payload bytes, paths, and all datatype dimensions;
limits are enforced without truncation.

Producers with fixed AES event fields may use `AesEventRecord`,
`AesEventAddress`, and `AesValueKind` with
`encode_aes_event_records_with_projection_and_limits`. This typed path avoids
constructing extensible textual field-name pairs and emits fields in canonical
order without a temporary sorting vector. It is not a validation bypass: the
same semantic checks, completeness rules, reference checks, datatype checks,
and `TelexLimits` run before encoding. `TelexRecord` remains the extensible
surface for parsing, registered fields, and generic Telex tooling.

For the opt-in v2 event vocabulary, `v2::validate_records` accepts the
effective profile, projection, node mapping, registered extension names and
limits. Its `ValidationResult` retains every diagnostic. The
`header_prose_cts` example exposes this as `events.diagnostics`, sorting
codes without removing duplicates. A completed diagnostic report can
describe an invalid stream. For repeated key-segment limit failures in one
address, the first diagnostic carries the path. Each occurrence retains
the record index, field and counter details. Use `v2::Events::import` for validated import.

Telex 2 exposes three operations for separate conformance checks.
`v2::parse_telex` reports syntax, explicit context and canonical spelling.
`v2::validate_telex` returns a diagnostic report for syntactically valid
input. `v2::canonicalize_telex` validates the selected node mapping and
registered fields before emitting text, enforcing both input and output
limits. Use `v2::read_telex` when a validated stream is required.

The default stream contains body events only. The optional
`aeon.document.v1` projection adds flat `header` records in a disjoint address
plane; it remains independent of the complete/partial AES profile selection.
In this checkout, ordinary Telex validation and writing use the revised v1
header mapping: `header=$.poem` names the `poem` header member. The same
textual spelling in `path` remains a body address. A quoted first member
`header=$.["aeon:poem"]` names the literal `aeon:poem` header member under
the revised mapping; it does not select the legacy shorthand. The explicit
`header_cutover` reader and writer remain available for pinned legacy
artifacts. The Film address uses the same member name with control bit 0 set.
Optional source provenance is record-local: `origin` may stand alone, while
`span` requires a canonical SHA-256 origin.
`audit_aes_source_provenance` verifies exact retained bytes, valid UTF-8, range
bounds, and scalar boundaries while distinguishing missing artifacts from
invalid evidence.

The crate also implements the candidate transport-neutral
`aes.transaction.v1` body, support-gated logical envelope, exact-order
transaction digest, and signature input. Generic inspection can report that a
verified transaction is ready for trusted authorization, but always reports
`actionable=false`. A transaction selecting
`aes.preparation.source-backed.v1` additionally remains unready until its
record provenance audit is complete.

The Telex codec has no runtime dependencies. Portable integrity uses the
`sha2` crate for SHA-256 rather than implementing a cryptographic primitive in
this repository. `serde_json` is a development dependency used by the conformance tests and
CTS adapter.

Run the Rust vector suite with:

```bash
cargo test --locked --manifest-path implementations/rust/Cargo.toml
```

## Experimental header cutover reader and writer

The `header_cutover` module in this checkout reads Telex and Film under the
[canonical AES header cutover candidate][cutover-spec]. Provide the input
and route mapping revisions from trusted external context. Film also takes
an independently pinned layout revision. The complete reader checks the
chosen mapping and layout before interpreting header records.

```rust
use aes_telex::{TelexLimits, header_cutover};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let revised = header_cutover::REVISED_HEADER_MAPPING_REVISION;
    let context = header_cutover::Context {
        input_mapping_revision: Some(revised),
        route_mapping_revision: Some(revised),
        require_document_projection: true,
    };
    let read = header_cutover::read_telex(
        "telex.aes=1\nprojection=aeon.document.v1\n\nheader=$.poem\nkind=ObjectNode\n",
        &context,
        &[],
        &TelexLimits::default(),
    )?;
    assert_eq!(read.native_addresses, [r#"$.<"aeon">.poem"#]);
    Ok(())
}
```

The return value carries the accepted stream and its native addresses in
record order. The separate header plane keeps a key distinct from an
identically spelled body key. Use `header_cutover::read_film` for complete
Film validation. `header_cutover::inspect_film_layout` returns borrowed provisional syntax
for the named kind table. Complete reads require the explicit context in
`header_cutover::read_film`. Continue using the
historically pinned provider for semantic admission of archived tagless
node forms. Keep the out-of-band revision pins attached to read results
stored or handed to another component.

Use the same mapping on both sides of a Telex–Film exchange. The 0.5.0
ordinary Film decoder accepts revised keys, but its path-arena and Candidate C
decoders still require the old spelling. This checkout aligns those decoders.
The opt-in cutover API covers
reading, logical-record reprojection, and canonical carrier output
from records that have already been projected. It does not parse AEON source or
authorize durable release of converted carriers. Use the historical mapping for
archived POEM 0.1 exchanges. ADTP remains on hold.

Build the adapter from this repository root.

```sh
cargo build --locked --manifest-path implementations/rust/Cargo.toml \
  --example header_cutover_reader_cts
```

From an [aeonite-cts checkout at the merged runner revision][reader-cts],
set `AES_CHECKOUT` to this repository's absolute path and run the same
reader subset as TypeScript.

```sh
python3 runners/run_aes_header_cutover.py \
  --sut "'$AES_CHECKOUT/implementations/rust/target/debug/examples/header_cutover_reader_cts'" \
  --case overlap-revised-literal-mode \
  --case missing-input-mapping --case missing-route-mapping --case unknown-input-mapping \
  --case legacy-input-revised-route-overlap --case revised-input-legacy-route-overlap \
  --case legacy-rejects-revised-bare-address --case partial-body-complete-header \
  --case partial-body-orphan-header-with-body-parent --case partial-body-allows-missing-body-parent \
  --case duplicate-header --case late-header --case header-without-document-projection \
  --case stale-tag-under-revised-address \
  --case legacy-node-on-matching-layout --case legacy-node-on-other-layout \
  --case tagged-node-on-matching-layout --case tagged-node-on-other-layout
```

This runs 18 selected cases in 24 adapter calls. The Rust integration tests
also exercise the legacy overlap reader, whose full CTS case includes Film
re-encoding.

### Logical-record reprojection

`header_cutover::reproject_records` takes trusted source and target mapping
revisions. It validates the input under the source rule, converts the first
header member and any named root `NodeLiteral` tag, then validates the complete
result under the target rule. Body records and descendant tags are preserved.
An empty first header member cannot be converted to the legacy mapping. Source
validation failures retain the `aes` stage; target and unrepresentable failures
use the `reprojection` stage. The caller remains responsible for associating
retained `origin` and `span` fields with their original source artifact.

```rust
use aes_telex::{TelexLimits, TelexRecord, header_cutover};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let legacy_records = vec![TelexRecord::new(vec![
        ("header".into(), "$.[\"aeon:poem\"]".into()),
        ("kind".into(), "ObjectNode".into()),
    ])];
    let pins = header_cutover::ReprojectionContext {
        source_mapping_revision: Some(header_cutover::LEGACY_HEADER_MAPPING_REVISION),
        target_mapping_revision: Some(header_cutover::REVISED_HEADER_MAPPING_REVISION),
    };
    let converted = header_cutover::reproject_records(
        &legacy_records, &pins, "aes.complete.v1", Some("aeon.document.v1"),
        &[], &TelexLimits::default(),
    )?;
    assert_eq!(converted[0].get("header"), Some("$.poem"));
    Ok(())
}
```

The pinned experimental CTS reprojection subset runs these three cases:

```sh
python3 runners/run_aes_header_cutover.py \
  --sut "'$AES_CHECKOUT/implementations/rust/target/debug/examples/header_cutover_reader_cts'" \
  --case empty-header-unrepresentable-in-legacy \
  --case reproject-tagged-nodes-forward \
  --case reproject-tagged-nodes-reverse
```

Together with the reader subset, this reprojection selection accounts for 21
of 33 candidate cases in 27 adapter calls. The carrier output case below adds
to that selection. This remains experimental
(`stable_conformance_claim=false`).

### Pinned carrier output

`header_cutover::write_telex` and `header_cutover::write_film` take the same
trusted input and route mapping commitments as the readers. They validate the
complete logical record stream under that mapping before returning canonical
carrier bytes. Film also requires an explicit layout revision. Its historical
layout accepts scalar and container records shared by both layouts; tagged
`NodeLiteral` records require the tagged layout. The output is an in-memory
value owned by the caller, with no external release or staging sink.

```rust
use aes_telex::{TelexLimits, TelexRecord, film::{FilmLimits, FilmStream}, header_cutover};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let revised = header_cutover::REVISED_HEADER_MAPPING_REVISION;
    let context = header_cutover::Context {
        input_mapping_revision: Some(revised),
        route_mapping_revision: Some(revised),
        require_document_projection: true,
    };
    let records = vec![TelexRecord::new(vec![
        ("header".into(), "$.poem".into()),
        ("kind".into(), "ObjectNode".into()),
    ])];
    let telex = header_cutover::write_telex(
        &records, &context, Some("aes.complete.v1"), Some("aeon.document.v1"),
        &[], &TelexLimits::default(),
    )?;
    let stream = FilmStream {
        profile: "aes.complete.v1".into(), profile_explicit: true,
        projection: Some("aeon.document.v1".into()), projection_explicit: true,
        records,
    };
    let film = header_cutover::write_film(
        &stream, &context, Some(header_cutover::LEGACY_FILM_LAYOUT_REVISION),
        &[], &FilmLimits::default(), &TelexLimits::default(),
    )?;
    assert_eq!(
        header_cutover::read_telex(&telex, &context, &[], &TelexLimits::default())?
            .native_addresses,
        [r#"$.<"aeon">.poem"#],
    );
    assert!(!film.is_empty());
    Ok(())
}
```

The native tests compare exact Telex and Film bytes for the overlapping legacy
address and the revised header/body collision, then read both carriers under
their selected pins. The experimental CTS `overlap-legacy-mode` case adds a
canonical Film round trip. Together with the earlier reader and reprojection
subset, Rust passes 22 of 33 candidate cases in 30 adapter calls before the
staged output case below. `stable_conformance_claim=false` remains in force.

From the pinned CTS checkout, run the additional case with the same `AES_CHECKOUT`
used above:

```sh
python3 runners/run_aes_header_cutover.py \
  --sut "'$AES_CHECKOUT/implementations/rust/target/debug/examples/header_cutover_reader_cts'" \
  --case overlap-legacy-mode
```

### Staged carrier release

`header_cutover::write_telex_staged` and `write_film_staged` build a bounded
provisional carrier in private memory, then validate the logical records and
read back the **exact encoded bytes** under the trusted mapping and Film layout
pins before returning them. The returned `released_bytes` is the carrier length.
No provisional bytes are passed to an application sink. Callers publish the
returned carrier only after success.

If terminal validation fails after encoding, `StagedWriteError` reports the
diagnostic `code()` and `stage()`, `staged_bytes=Some(length)`,
`released_bytes()=0`, and `discard_staging()=true`. Provisional Film bytes are
cleared before that error is returned. A pin, syntax, or carrier-limit failure
before a complete provisional carrier has `staged_bytes=None` and
`discard_staging()=false`. The original diagnostic remains in `cause`.

Within the example above, after constructing `stream` and `context`:

```rust
let staged = header_cutover::write_telex_staged(
    &stream.records, &context, Some("aes.complete.v1"),
    Some("aeon.document.v1"), &[], &TelexLimits::default(),
)?;
assert_eq!(staged.released_bytes, staged.wire.len());
// Publish staged.wire after this point.
```

The pinned experimental CTS `late-header-discards-staged-output` case verifies
that a body record followed by a header record produces `AES_HEADER_ORDER`,
zero released bytes, and discarded staging. With this case, Rust passes 23 of
33 candidate cases in 31 adapter calls before the migration gate below. This is an opt-in candidate API, not
a default cutover or durable Film writer approval.

### Migration evidence gate

`header_cutover::admit_migration_evidence` checks a protected claim before it
is accepted across the header mapping change. Pass a `ReprojectionContext`
with trusted source and target revision pins, a `MigrationEvidence` containing
one claim identity and an opaque binding, and two application verifiers. The
binding verifier must authenticate that opaque evidence and return a
`VerifiedMappingBinding` naming the **source** revision and the same claim
identity. Only then does the gate call the content verifier with that identity.
Both checks must succeed; a matching digest or revision label alone does not
authenticate a mapping binding.

The Rust signature requires both verifier callbacks at compile time. A verifier
`Err` fails closed at the `integrity` stage; missing/unsupported pins fail at
`context` before either callback runs. The caller is responsible for the trust
store, actual content verification, and any new claim issued for the target
mapping. This gate supplies policy sequencing; it does not implement signatures,
hashes, an integrity envelope, or re-signing.

The experimental CTS `cross-cutover-integrity-needs-revision-binding` case
supplies simulated verifier outcomes: a matching digest without authenticated
mapping evidence is rejected. With this case, Rust passes 24 of 33 candidate
cases in 32 adapter calls. Source projection remains outside this Rust subset.
The result has `stable_conformance_claim=false` and does not establish
cryptographic interoperability.

From the pinned CTS checkout:

```sh
python3 runners/run_aes_header_cutover.py \
  --sut "'$AES_CHECKOUT/implementations/rust/target/debug/examples/header_cutover_reader_cts'" \
  --case cross-cutover-integrity-needs-revision-binding
```

[cutover-spec]: https://github.com/aeonite-org/aeonite-specs/blob/197989f5f30a7181dd57f794f4ffdb96ea02a127/sources/aes/v1/aes-header-projection-cutover-v1.aeon
[reader-cts]: https://github.com/aeonite-org/aeonite-cts/tree/830e188a6b5bdfd418bdf149ecf1cd6c97be127f

## Benchmarks

Run the native bulk-operation benchmark with:

```bash
cargo run --release --example bench_telex --manifest-path implementations/rust/Cargo.toml
```

Run the phase-separated T0 scalar comparison across Film, Telex, portable JSON,
and resident AES validation with:

```bash
npm run bench:scalar
```

The comparison labels syntax, provisional-owned, complete-validation, and
encoding boundaries independently. Its raw JSON engine rows intentionally omit
AES validation; the adapter and validated-adapter rows expose the additional
work explicitly.

The document-pipeline research harness compares sequential Telex parse plus
complete validation with a bounded two-worker handoff and a two-lane 2×2 tile
across independent documents:

```bash
npm run bench:pipeline
```

This measures steady-state document throughput. It does not claim that one
document is parsed and semantically validated concurrently; that requires a
separate incremental semantic-state contract.

Count heap allocations for the corresponding native Film, checkpointed
Candidate C, Telex, and resident AES operations with:

```bash
npm run profile:allocations
```

The profiling allocator is a development-only dependency. Each operation runs
in an isolated child process so its count has one unambiguous lifetime; setup
and one warm-up pass occur before profiling begins. Candidate C rows separate
checkpoint indexing, compact physical decode, compact decode plus validation,
compatibility conversion to general owned AES records, and encoding.

The Rust and JavaScript implementations intentionally do not call each other or
share codec source. Their common authorities are the transport-neutral portable
AES event contract, the published Telex encoding, and the shared vectors.

## Film v1 draft reference

`film` implements the selected table-free binary layout defined by the Film v1
normative draft. It provides borrowed Film views, explicit owned
materialization and complete validation, canonical stream context, framed
records, the fixed kind table, structured datatypes, provenance, spans, named
extensions, Film-local limits, and direct Telex transcoders over the existing
portable AES record model. The historical `film_candidate_a` module re-exports
this surface temporarily for local prototype compatibility.

This checkout provides the tagged-node development mapping. The published
crate at the historical provider pin claims all 128 operations in immutable
`film-cts-v1-snapshot-0.4`. Current source is tested with the repository-local
Film vectors and the frozen tagged-node snapshot. The writer is
available for conformance tooling and experimentation. Durable interchange
requires the separate reader deployment and compatibility review gate.

`film_candidate_b` is an archived, deliberately stateful comparator. It
replaces each address with the longest UTF-8 prefix shared with the previous
address in the same address plane plus an inline suffix. It uses the distinct
experimental `O_B FF 00` preamble and can never be represented as
`film.aes=1`. Its general decoder reads Candidate B directly, supports all Film
record fields, enforces limits and prefix canonicality, and performs complete
AES validation without constructing an intermediate Film v1 buffer. The
historical transcode decoder remains available under an explicit
`*_via_film_v1_*` name for benchmark comparison only.

`film_candidate_c` is a separate checkpointed experiment with an `O_C FF 00`
preamble. Every 256-record block resets both address planes and encodes the
first body and header address used in that block absolutely. It provides a
checkpoint directory and independently decodable provisional blocks, and
decodes all Film fields into a compact typed result with one text slab and
bounded side tables. Its decoder reconstructs each address in a reusable
per-plane buffer rather than allocating an address buffer per record. Its
complete-validation adapter feeds that representation
directly to the portable AES validator, borrowing common fields and preparing
only sparse datatype and formatted-provenance metadata. Candidate C remains
research code, not a Film v1 revision. An explicit cached-path decoder variant
retains parsed segment evidence for benchmarking; it is not the default because
the matched experiment found no material completion win and a 2.36–3.70×
retained-storage increase. A separate shared transient path-arena validator
stores parsed segments in one temporary allocation family and discards them
before returning. Explicit Film v1 and Candidate C entry points exercise it;
normal decoding remains unchanged because tiny documents do not consistently
amortize its setup cost.

Run its focused tests and native benchmark with:

```bash
cargo test --locked --manifest-path implementations/rust/Cargo.toml --test film
cargo test --locked --manifest-path implementations/rust/Cargo.toml --test film_api
cargo test --locked --manifest-path implementations/rust/Cargo.toml --test film_conformance
cargo test --locked --manifest-path implementations/rust/Cargo.toml --test film_candidate_b
cargo test --locked --manifest-path implementations/rust/Cargo.toml --test film_candidate_c
cargo run --release --locked --example bench_film_candidate_a --manifest-path implementations/rust/Cargo.toml
cargo run --release --locked --example compare_film_layouts --manifest-path implementations/rust/Cargo.toml -- path/to/input.telex.aes
```

Set `FILM_BENCH_OUTPUT_DIR` or `FILM_COMPARE_OUTPUT_DIR` to retain generated
Telex and candidate bytes for equal external-compression comparisons.

The fuzz-only crate under `fuzz/` sends arbitrary CTS-seeded bytes through the
borrowed and validated Film decoders under libFuzzer and AddressSanitizer. It is
kept outside the reference crate's runtime and test dependency graph. Run the
bounded local gate with `npm run fuzz:film`; continuing and corpus-management
commands are documented in the repository's
[`fuzz/README.md`](https://github.com/AltoPelago/aes/blob/main/implementations/rust/fuzz/README.md).

## Historical empty-key provider for AEON 0.17

Version 0.3.2 carries the merged ordinary-empty-member/attribute
canonical-path fix. Version 0.3.1 still rejects those paths; a newer sibling
checkout is not registry equivalence. Empty members stay distinct from root and
retain ordinary duplicate checks. Values, nonempty paths, transport tags and
consumer limits are unchanged. No Film durable-writer enablement is implied.

See the [release instructions](https://github.com/AltoPelago/aes/blob/main/RELEASING.md)
for tagged-node qualification and the historical provider pin.
