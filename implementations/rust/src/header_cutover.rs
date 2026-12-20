//! Opt-in reader and writer for the experimental AES v1 header projection cutover.
//!
//! Supply input and route commitments from trusted configuration. The bytes
//! themselves do not identify which header mapping or Film layout applies.

use std::{collections::HashSet, error::Error, fmt};

use crate::film::{
    FilmError, FilmLayout, FilmLimits, FilmRecordView, FilmStream, FilmStreamView,
    decode_film_view_with_layout, encode_film_for_header_staging,
    encode_film_with_header_mapping_and_limits, film_validation_result,
};
use crate::{
    AEON_DOCUMENT_PROJECTION, COMPLETE_AES_PROFILE, Diagnostic, ParsedTelex, TelexEncodeError,
    TelexLimits, TelexRecord, TelexSyntaxError, ValidationResult, canonical_json_string,
    decode_json_string, encode_telex_for_header_staging, encode_telex_with_projection_and_limits,
    limit_diagnostic, parse_canonical_data_path, parse_telex_with_limits, record_address,
    valid_bare_member, validate_record_views_for_header_mapping,
};

pub const LEGACY_HEADER_MAPPING_REVISION: &str = "7a38fe417835c107e5a0539062120fdccb379bff";
pub const REVISED_HEADER_MAPPING_REVISION: &str = "197989f5f30a7181dd57f794f4ffdb96ea02a127";
pub const CANONICAL_HEADER_MAPPING_REVISION: &str = "08397dcbd5a77ab3357906befac4757b9c07496e";
pub const LEGACY_FILM_LAYOUT_REVISION: &str = "242daa4214237cdc70d512b593c126615ab0556b";
pub const TAGGED_FILM_LAYOUT_REVISION: &str = "7fd63f608aaa5925af21a49e5285ddc29f6910e6";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderMapping {
    Legacy,
    Revised,
}

/// Out-of-band mapping commitments for a cutover read.
#[derive(Debug, Default, Clone, Copy)]
pub struct Context<'a> {
    pub input_mapping_revision: Option<&'a str>,
    pub route_mapping_revision: Option<&'a str>,
    pub require_document_projection: bool,
}

/// Explicit source and target mapping commitments for logical reprojection.
#[derive(Debug, Default, Clone, Copy)]
pub struct ReprojectionContext<'a> {
    pub source_mapping_revision: Option<&'a str>,
    pub target_mapping_revision: Option<&'a str>,
}

/// Opaque evidence for a protected stream or integrity claim. The mapping
/// binding has authority only after the caller's verifier authenticates it.
pub struct MigrationEvidence<'a, Binding: ?Sized> {
    pub claim_id: &'a str,
    pub mapping_binding: Option<&'a Binding>,
}

/// Result returned by a trusted verifier after authenticating the binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedMappingBinding {
    pub mapping_revision: String,
    pub claim_id: String,
}

/// A fully validated reader result with native addresses in record order.
#[derive(Debug)]
pub struct Read<Stream> {
    pub stream: Stream,
    pub native_addresses: Vec<String>,
}

/// Provisional layout output. Semantic read methods require the cutover context.
///
/// ```compile_fail
/// use aes_telex::{TelexLimits, film::FilmLimits, header_cutover};
///
/// let aes_limits = TelexLimits::default();
/// let view = header_cutover::inspect_film_layout(
///     &[], Some(header_cutover::TAGGED_FILM_LAYOUT_REVISION),
///     &FilmLimits::default(), &aes_limits,
/// ).expect("layout selection");
/// let _validated = view.to_validated_owned(&[], &aes_limits);
/// ```
#[derive(Debug)]
pub struct FilmLayoutInspection<'a> {
    pub profile: &'a str,
    pub profile_explicit: bool,
    pub projection: Option<&'a str>,
    pub projection_explicit: bool,
    pub records: Vec<FilmRecordView<'a>>,
}

#[derive(Debug)]
pub enum ReadError {
    Context {
        code: &'static str,
        detail: &'static str,
    },
    Aes(Vec<Diagnostic>),
    Reprojection(Vec<Diagnostic>),
    Integrity {
        code: &'static str,
        detail: &'static str,
    },
    Telex(TelexSyntaxError),
    TelexEncode(TelexEncodeError),
    Film(FilmError),
}

impl ReadError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Context { code, .. } => code,
            Self::Aes(items) => items.first().map_or("AES_INVALID_EVENT", |item| item.code),
            Self::Reprojection(items) => {
                items.first().map_or("AES_INVALID_EVENT", |item| item.code)
            }
            Self::Integrity { code, .. } => code,
            Self::Telex(error) => error.code,
            Self::TelexEncode(error) => error.code,
            Self::Film(error) => error.code,
        }
    }

    #[must_use]
    pub fn stage(&self) -> &'static str {
        match self {
            Self::Context { .. } => "context",
            Self::Aes(_) => "aes",
            Self::Reprojection(_) => "reprojection",
            Self::Integrity { .. } => "integrity",
            Self::Telex(_) => "telex",
            Self::TelexEncode(_) => "telex",
            Self::Film(error) if error.code == "FILM_AES_INVALID" => "aes",
            Self::Film(_) => "film",
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Context { code, detail } | Self::Integrity { code, detail } => {
                write!(f, "{code}: {detail}")
            }
            Self::Aes(items) | Self::Reprojection(items) => match items.first() {
                Some(item) => write!(f, "{}: {}", item.code, item.message),
                None => f.write_str("Portable AES validation failed"),
            },
            Self::Telex(error) => error.fmt(f),
            Self::TelexEncode(error) => error.fmt(f),
            Self::Film(error) => error.fmt(f),
        }
    }
}

impl Error for ReadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Telex(error) => Some(error),
            Self::TelexEncode(error) => Some(error),
            Self::Film(error) => Some(error),
            _ => None,
        }
    }
}

/// A canonical Telex carrier released only after exact-byte terminal validation.
#[derive(Debug)]
pub struct StagedTelex {
    pub wire: String,
    pub released_bytes: usize,
}

/// A canonical Film carrier released only after exact-byte terminal validation.
#[derive(Debug)]
pub struct StagedFilm {
    pub bytes: Vec<u8>,
    pub released_bytes: usize,
}

/// A staged write failure. `staged_bytes` is present only when a complete
/// provisional carrier existed and was discarded after terminal validation.
#[derive(Debug)]
pub struct StagedWriteError {
    pub cause: Box<ReadError>,
    pub staged_bytes: Option<usize>,
}

impl StagedWriteError {
    #[must_use]
    pub fn code(&self) -> &'static str {
        self.cause.code()
    }

    #[must_use]
    pub fn stage(&self) -> &'static str {
        self.cause.stage()
    }

    #[must_use]
    pub const fn released_bytes(&self) -> usize {
        0
    }

    #[must_use]
    pub const fn discard_staging(&self) -> bool {
        self.staged_bytes.is_some()
    }
}

impl fmt::Display for StagedWriteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.cause.fmt(f)
    }
}

impl Error for StagedWriteError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.cause)
    }
}

fn mapping(context: &Context<'_>) -> Result<HeaderMapping, ReadError> {
    let (Some(input), Some(route)) = (
        context.input_mapping_revision,
        context.route_mapping_revision,
    ) else {
        return Err(ReadError::Context {
            code: "AES_COMPAT_CONTEXT_REQUIRED",
            detail: "Both input and route mapping revisions are required",
        });
    };
    let resolve = |pin| match pin {
        LEGACY_HEADER_MAPPING_REVISION => Ok(HeaderMapping::Legacy),
        REVISED_HEADER_MAPPING_REVISION => Ok(HeaderMapping::Revised),
        CANONICAL_HEADER_MAPPING_REVISION => Ok(HeaderMapping::Revised),
        _ => Err(ReadError::Context {
            code: "AES_COMPAT_UNSUPPORTED_CONTRACT",
            detail: "The input or route names an unsupported mapping revision",
        }),
    };
    let selected = resolve(input)?;
    let routed = resolve(route)?;
    if input != route || selected != routed {
        return Err(ReadError::Context {
            code: "AES_COMPAT_MAPPING_MISMATCH",
            detail: "The input and route commit to different mapping revisions",
        });
    }
    Ok(selected)
}

fn film_layout(pin: Option<&str>) -> Result<FilmLayout, ReadError> {
    match pin {
        Some(LEGACY_FILM_LAYOUT_REVISION) => Ok(FilmLayout::Legacy),
        Some(TAGGED_FILM_LAYOUT_REVISION) => Ok(FilmLayout::Tagged),
        None => Err(ReadError::Context {
            code: "AES_COMPAT_CONTEXT_REQUIRED",
            detail: "An explicit Film layout revision is required",
        }),
        Some(_) => Err(ReadError::Context {
            code: "AES_COMPAT_UNSUPPORTED_CONTRACT",
            detail: "The route names an unsupported Film layout revision",
        }),
    }
}

fn enforce_route_projection(
    context: &Context<'_>,
    projection: Option<&str>,
) -> Result<(), ReadError> {
    if context.require_document_projection && projection != Some(AEON_DOCUMENT_PROJECTION) {
        return Err(ReadError::Aes(vec![Diagnostic::new(
            "AES_HEADER_REQUIRES_PROJECTION",
            "The route requires the AEON document projection",
        )]));
    }
    Ok(())
}

fn validate(
    records: &[TelexRecord],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
    mapping: HeaderMapping,
) -> ValidationResult {
    validate_record_views_for_header_mapping(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        Some(mapping),
    )
}

fn require_valid(validation: ValidationResult) -> Result<(), ReadError> {
    if validation.valid {
        Ok(())
    } else {
        Err(ReadError::Aes(validation.diagnostics))
    }
}

// All addresses below have passed complete validation under the selected mapping.
fn native_addresses(
    records: &[TelexRecord],
    mapping: HeaderMapping,
) -> Result<Vec<String>, ReadError> {
    records
        .iter()
        .map(|record| {
            let invalid = || {
                ReadError::Aes(vec![Diagnostic::new(
                    "AES_INVALID_HEADER_PATH",
                    "Cannot reconstruct a native address",
                )])
            };
            let Some(header) = record.get("header") else {
                return record.get("path").map(str::to_owned).ok_or_else(invalid);
            };
            let mut native = String::from("$.<\"aeon\">");
            if mapping == HeaderMapping::Revised {
                native.push_str(header.strip_prefix('$').ok_or_else(invalid)?);
            } else {
                let (decoded, last_quote) = decode_json_string(header, 3).map_err(|_| invalid())?;
                let member = decoded.strip_prefix("aeon:").ok_or_else(invalid)?;
                native.push('.');
                if valid_bare_member(member) {
                    native.push_str(member);
                } else {
                    native.push('[');
                    native.push_str(&canonical_json_string(member));
                    native.push(']');
                }
                native.push_str(header.get(last_quote + 2..).ok_or_else(invalid)?);
            }
            Ok(native)
        })
        .collect()
}

fn validate_native_fields(records: &[TelexRecord], limits: &TelexLimits) -> Result<(), ReadError> {
    if records.len() > limits.max_events {
        return Err(ReadError::Aes(vec![limit_diagnostic(
            "max_events",
            records.len(),
            limits.max_events,
        )]));
    }

    let mut names = HashSet::new();
    for (index, record) in records.iter().enumerate() {
        let fields = record.fields();
        if fields.len() > limits.max_fields_per_event {
            return Err(ReadError::Aes(vec![
                limit_diagnostic(
                    "max_fields_per_event",
                    fields.len(),
                    limits.max_fields_per_event,
                )
                .at_record(index, None),
            ]));
        }
        names.clear();
        for (field, _) in fields {
            let diagnostic = if matches!(field.as_str(), "generics" | "clarifiers") {
                // TelexRecord stores these components in its typed descriptor.
                Diagnostic::new(
                    "AES_DATATYPE_COMPONENTS",
                    "Datatype components must be structured",
                )
            } else if !names.insert(field.as_str()) {
                Diagnostic::new("AES_INVALID_EVENT", "A record cannot repeat a field")
            } else {
                continue;
            };
            return Err(ReadError::Aes(vec![
                diagnostic
                    .at_record(index, record_address(record))
                    .with_field(field),
            ]));
        }
    }
    Ok(())
}

/// Validate already-decoded records under an explicitly selected header mapping.
pub fn validate_records(
    records: &[TelexRecord],
    context: &Context<'_>,
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<(), ReadError> {
    let selected = mapping(context)?;
    enforce_route_projection(context, projection)?;
    validate_native_fields(records, limits)?;
    require_valid(validate(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        selected,
    ))
}

fn reprojection_error(code: &'static str, detail: &'static str) -> ReadError {
    ReadError::Reprojection(vec![Diagnostic::new(code, detail)])
}

fn reproject_record(
    record: &TelexRecord,
    source: HeaderMapping,
    target: HeaderMapping,
) -> Result<TelexRecord, ReadError> {
    let Some(header) = record.get("header") else {
        return Ok(record.clone());
    };
    // Source validation has already established a canonical first header member.
    let details = parse_canonical_data_path(header).map_err(|_| {
        reprojection_error("AES_INVALID_HEADER_PATH", "Invalid source header address")
    })?;
    let first = details.segments.first().ok_or_else(|| {
        reprojection_error("AES_INVALID_HEADER_PATH", "Missing first header member")
    })?;
    let first_end = first.prefix_end;
    let first_text = header.get(2..first_end).ok_or_else(|| {
        reprojection_error("AES_INVALID_HEADER_PATH", "Invalid first header member")
    })?;
    let source_member = if first_text.starts_with('[') {
        decode_json_string(header, 3)
            .map_err(|_| {
                reprojection_error("AES_INVALID_HEADER_PATH", "Invalid quoted header member")
            })?
            .0
    } else {
        first_text.to_owned()
    };
    let native_member = if source == HeaderMapping::Legacy {
        source_member.strip_prefix("aeon:").ok_or_else(|| {
            reprojection_error(
                "AES_INVALID_HEADER_PATH",
                "Legacy header lacks its synthetic prefix",
            )
        })?
    } else {
        &source_member
    };
    if target == HeaderMapping::Legacy && native_member.is_empty() {
        return Err(reprojection_error(
            "AES_COMPAT_UNREPRESENTABLE",
            "An empty first header member cannot be represented in the legacy mapping",
        ));
    }
    let target_member = if target == HeaderMapping::Legacy {
        format!("aeon:{native_member}")
    } else {
        native_member.to_owned()
    };
    let first_rendered = if valid_bare_member(&target_member) {
        target_member.clone()
    } else {
        format!("[{}]", canonical_json_string(&target_member))
    };
    let target_header = format!("$.{first_rendered}{}", &header[first_end..]);
    let root_node = details.segments.len() == 1 && record.get("kind") == Some("NodeLiteral");
    let mut projected = record.clone();
    for (field, value) in &mut projected.fields {
        if field == "header" {
            *value = target_header.clone();
        } else if root_node && field == "tag" {
            *value = target_member.clone();
        }
    }
    Ok(projected)
}

/// Validate under the source mapping, convert, then validate under the target.
///
/// Body records and source provenance are retained byte-for-byte. Applications
/// must keep any `origin` and `span` attached to the same identified artifact.
pub fn reproject_records(
    records: &[TelexRecord],
    context: &ReprojectionContext<'_>,
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<Vec<TelexRecord>, ReadError> {
    let source_context = Context {
        input_mapping_revision: context.source_mapping_revision,
        route_mapping_revision: context.source_mapping_revision,
        require_document_projection: false,
    };
    let target_context = Context {
        input_mapping_revision: context.target_mapping_revision,
        route_mapping_revision: context.target_mapping_revision,
        require_document_projection: false,
    };
    let source = mapping(&source_context)?;
    let target = mapping(&target_context)?;
    validate_records(
        records,
        &source_context,
        profile,
        projection,
        registered_fields,
        limits,
    )?;
    let projected: Vec<_> = records
        .iter()
        .map(|record| reproject_record(record, source, target))
        .collect::<Result<_, _>>()?;
    validate_records(
        &projected,
        &target_context,
        profile,
        projection,
        registered_fields,
        limits,
    )
    .map_err(|error| match error {
        ReadError::Aes(diagnostics) => ReadError::Reprojection(diagnostics),
        other => other,
    })?;
    Ok(projected)
}

/// Admit a claim across the mapping cutover only after trusted binding and
/// content verification. The callbacks implement application-specific trust;
/// this function does not compute signatures, hashes, or reissue claims.
///
/// Both revision pins are selected before evidence is inspected or callbacks
/// are invoked. The binding verifier must authenticate the supplied opaque
/// evidence and return the revision and claim identity it actually covers.
pub fn admit_migration_evidence<
    Binding: ?Sized,
    VerifyBinding,
    VerifyContent,
    BindingError,
    ContentError,
>(
    evidence: &MigrationEvidence<'_, Binding>,
    context: &ReprojectionContext<'_>,
    verify_mapping_binding: VerifyBinding,
    verify_content_claim: VerifyContent,
) -> Result<(), ReadError>
where
    VerifyBinding: FnOnce(&Binding) -> Result<Option<VerifiedMappingBinding>, BindingError>,
    VerifyContent: FnOnce(&str) -> Result<bool, ContentError>,
{
    let source_context = Context {
        input_mapping_revision: context.source_mapping_revision,
        route_mapping_revision: context.source_mapping_revision,
        require_document_projection: false,
    };
    let target_context = Context {
        input_mapping_revision: context.target_mapping_revision,
        route_mapping_revision: context.target_mapping_revision,
        require_document_projection: false,
    };
    mapping(&source_context)?;
    mapping(&target_context)?;

    let claim_id = evidence.claim_id;
    if claim_id.is_empty() {
        return Err(ReadError::Integrity {
            code: "AES_INTEGRITY_CLAIM_REQUIRED",
            detail: "A protected stream or claim identity is required",
        });
    }
    let Some(binding) = evidence.mapping_binding else {
        return Err(ReadError::Integrity {
            code: "AES_INTEGRITY_MAPPING_BINDING_REQUIRED",
            detail: "The protected claim requires an authenticated source mapping binding",
        });
    };
    let verified = verify_mapping_binding(binding).map_err(|_| ReadError::Integrity {
        code: "AES_INTEGRITY_VERIFICATION_FAILED",
        detail: "The trusted mapping-binding verifier failed",
    })?;
    if !verified.is_some_and(|verified| {
        Some(verified.mapping_revision.as_str()) == context.source_mapping_revision
            && verified.claim_id == claim_id
    }) {
        return Err(ReadError::Integrity {
            code: "AES_INTEGRITY_MAPPING_BINDING_REQUIRED",
            detail: "The protected claim requires an authenticated binding to its source mapping revision",
        });
    }
    let content_verified = verify_content_claim(claim_id).map_err(|_| ReadError::Integrity {
        code: "AES_INTEGRITY_VERIFICATION_FAILED",
        detail: "The trusted content verifier failed",
    })?;
    if !content_verified {
        return Err(ReadError::Integrity {
            code: "AES_INTEGRITY_CLAIM_MISMATCH",
            detail: "The protected content does not match its verified claim",
        });
    }
    Ok(())
}

/// Write canonical Telex from logical records under an explicit mapping.
///
/// The complete input is validated before any bytes are returned. `Some` profile
/// and projection values are written as explicit declarations.
pub fn write_telex(
    records: &[TelexRecord],
    context: &Context<'_>,
    profile: Option<&str>,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<String, ReadError> {
    validate_records(
        records,
        context,
        profile.unwrap_or(COMPLETE_AES_PROFILE),
        projection,
        registered_fields,
        limits,
    )?;
    encode_telex_with_projection_and_limits(records, profile, projection, limits)
        .map_err(ReadError::TelexEncode)
}

/// Write canonical Film from logical records under explicit mapping and layout pins.
///
/// The legacy Film layout can carry the scalar and container records shared by
/// both layouts. Tagged `NodeLiteral` records require the tagged layout.
pub fn write_film(
    stream: &FilmStream,
    context: &Context<'_>,
    film_layout_revision: Option<&str>,
    registered_fields: &[&str],
    film_limits: &FilmLimits,
    aes_limits: &TelexLimits,
) -> Result<Vec<u8>, ReadError> {
    let selected = mapping(context)?;
    let layout = film_layout(film_layout_revision)?;
    enforce_route_projection(context, stream.projection.as_deref())?;
    validate_native_fields(&stream.records, aes_limits)?;
    encode_film_with_header_mapping_and_limits(
        stream,
        registered_fields,
        film_limits,
        aes_limits,
        selected,
        layout,
    )
    .map_err(|error| {
        if error.code == "FILM_AES_INVALID" {
            ReadError::Aes(error.diagnostics)
        } else {
            ReadError::Film(error)
        }
    })
}

/// Stage Telex privately, then validate the exact encoded carrier before release.
/// Mapping pins are checked before reading records. An encoding failure has no
/// complete staged carrier; a terminal failure reports discarded staging.
pub fn write_telex_staged(
    records: &[TelexRecord],
    context: &Context<'_>,
    profile: Option<&str>,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<StagedTelex, StagedWriteError> {
    mapping(context).map_err(|cause| StagedWriteError {
        cause: Box::new(cause),
        staged_bytes: None,
    })?;
    enforce_route_projection(context, projection).map_err(|cause| StagedWriteError {
        cause: Box::new(cause),
        staged_bytes: None,
    })?;
    let wire =
        encode_telex_for_header_staging(records, profile, projection, limits).map_err(|error| {
            StagedWriteError {
                cause: Box::new(ReadError::TelexEncode(error)),
                staged_bytes: None,
            }
        })?;
    let staged_bytes = wire.len();
    if let Err(cause) = validate_records(
        records,
        context,
        profile.unwrap_or(COMPLETE_AES_PROFILE),
        projection,
        registered_fields,
        limits,
    )
    .and_then(|()| read_telex(&wire, context, registered_fields, limits).map(|_| ()))
    {
        return Err(StagedWriteError {
            cause: Box::new(cause),
            staged_bytes: Some(staged_bytes),
        });
    }
    Ok(StagedTelex {
        wire,
        released_bytes: staged_bytes,
    })
}

/// Stage Film privately, then validate the exact encoded carrier before release.
/// A terminal failure clears provisional Film bytes before returning its error.
pub fn write_film_staged(
    stream: &FilmStream,
    context: &Context<'_>,
    film_layout_revision: Option<&str>,
    registered_fields: &[&str],
    film_limits: &FilmLimits,
    aes_limits: &TelexLimits,
) -> Result<StagedFilm, StagedWriteError> {
    mapping(context).map_err(|cause| StagedWriteError {
        cause: Box::new(cause),
        staged_bytes: None,
    })?;
    let layout = film_layout(film_layout_revision).map_err(|cause| StagedWriteError {
        cause: Box::new(cause),
        staged_bytes: None,
    })?;
    enforce_route_projection(context, stream.projection.as_deref()).map_err(|cause| {
        StagedWriteError {
            cause: Box::new(cause),
            staged_bytes: None,
        }
    })?;
    // Admit caller-owned field structure before Film's physical duplicate scan.
    // The staged carrier still defers mapping-specific AES validation.
    validate_native_fields(&stream.records, aes_limits).map_err(|cause| StagedWriteError {
        cause: Box::new(cause),
        staged_bytes: None,
    })?;
    let mut bytes = encode_film_for_header_staging(stream, film_limits, aes_limits, layout)
        .map_err(|error| StagedWriteError {
            cause: Box::new(ReadError::Film(error)),
            staged_bytes: None,
        })?;
    let staged_bytes = bytes.len();
    if let Err(cause) = validate_records(
        &stream.records,
        context,
        &stream.profile,
        stream.projection.as_deref(),
        registered_fields,
        aes_limits,
    )
    .and_then(|()| {
        read_film(
            &bytes,
            context,
            film_layout_revision,
            registered_fields,
            film_limits,
            aes_limits,
        )
        .map(|_| ())
    }) {
        bytes.fill(0);
        return Err(StagedWriteError {
            cause: Box::new(cause),
            staged_bytes: Some(staged_bytes),
        });
    }
    Ok(StagedFilm {
        bytes,
        released_bytes: staged_bytes,
    })
}

/// Read and validate the complete Telex stream before returning native addresses.
pub fn read_telex(
    input: &str,
    context: &Context<'_>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<Read<ParsedTelex>, ReadError> {
    let selected = mapping(context)?;
    let stream = parse_telex_with_limits(input, limits).map_err(ReadError::Telex)?;
    let projection = stream.projection.as_deref();
    enforce_route_projection(context, projection)?;
    require_valid(validate(
        &stream.records,
        &stream.profile,
        projection,
        registered_fields,
        limits,
        selected,
    ))?;
    let native_addresses = native_addresses(&stream.records, selected)?;
    Ok(Read {
        stream,
        native_addresses,
    })
}

/// Inspect the explicitly selected physical Film layout. The borrowed data is provisional.
pub fn inspect_film_layout<'a>(
    input: &'a [u8],
    pin: Option<&str>,
    film_limits: &FilmLimits,
    aes_limits: &TelexLimits,
) -> Result<FilmLayoutInspection<'a>, ReadError> {
    let view = decode_pinned_film(input, pin, film_limits, aes_limits)?;
    Ok(FilmLayoutInspection {
        profile: view.profile,
        profile_explicit: view.profile_explicit,
        projection: view.projection,
        projection_explicit: view.projection_explicit,
        records: view.records,
    })
}

fn decode_pinned_film<'a>(
    input: &'a [u8],
    pin: Option<&str>,
    film_limits: &FilmLimits,
    aes_limits: &TelexLimits,
) -> Result<FilmStreamView<'a>, ReadError> {
    let layout = film_layout(pin)?;
    decode_film_view_with_layout(input, film_limits, aes_limits, layout).map_err(ReadError::Film)
}

/// Read Film under independently selected mapping and layout revisions.
pub fn read_film(
    input: &[u8],
    context: &Context<'_>,
    film_layout_revision: Option<&str>,
    registered_fields: &[&str],
    film_limits: &FilmLimits,
    aes_limits: &TelexLimits,
) -> Result<Read<FilmStream>, ReadError> {
    let selected = mapping(context)?;
    let view = decode_pinned_film(input, film_layout_revision, film_limits, aes_limits)?;
    enforce_route_projection(context, view.projection)?;
    let stream = view.to_owned_unvalidated();
    let validation = validate(
        &stream.records,
        &stream.profile,
        stream.projection.as_deref(),
        registered_fields,
        aes_limits,
        selected,
    );
    film_validation_result(validation, input.len()).map_err(ReadError::Film)?;
    let native_addresses = native_addresses(&stream.records, selected)?;
    Ok(Read {
        stream,
        native_addresses,
    })
}
