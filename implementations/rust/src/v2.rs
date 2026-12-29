//! Explicit 2026-12-25 AES vocabulary with the revised header mapping.
//! Select the node representation separately from the physical version.
//! Readers and writers return only complete, validated results.

use super::*;
use crate::film::{FilmLayout, FilmLimits, FilmStream};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Nodes {
    Indexed,
    Tagged,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Carrier {
    Telex,
    Film,
}

/// The original diagnostic is preserved, including its record or byte offset.
#[derive(Debug)]
pub enum Error {
    Aes(Vec<Diagnostic>),
    Telex(TelexSyntaxError),
    Write(TelexEncodeError),
    Film(film::FilmError),
    Input(&'static str),
}

impl Error {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Aes(d) => d.first().map_or("AES_INVALID_EVENT", |d| d.code),
            Self::Telex(d) => d.code,
            Self::Write(d) => d.code,
            Self::Film(d) => d.code,
            Self::Input(code) => code,
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}

/// A fixed point has no CR, blank edge, nonempty horizontal-only
/// line or common first indentation character among nonblank lines.
#[must_use]
pub fn valid_prose(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    if text.contains('\r') || text.starts_with('\n') || text.ends_with('\n') {
        return false;
    }
    let mut common = text.as_bytes().first();
    for line in text.split('\n').filter(|line| !line.is_empty()) {
        if line.trim_matches([' ', '\t']).is_empty() {
            return false;
        }
        if line.as_bytes().first() != common {
            common = None;
        }
    }
    !matches!(common, Some(b' ' | b'\t'))
}

/// Validate portable v2 records independently of carrier framing. Return the
/// effective profile and every diagnostic, including repeated occurrences.
/// Field registrations apply only to this validation, never to a later import.
#[must_use]
pub fn validate_records(
    records: &[TelexRecord],
    profile: &str,
    projection: Option<&str>,
    nodes: Nodes,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> ValidationResult {
    if records.len() > limits.max_events {
        return ValidationResult {
            valid: false,
            profile: profile.to_owned(),
            diagnostics: vec![limit_diagnostic(
                "max_events",
                records.len(),
                limits.max_events,
            )],
        };
    }
    validate_selected(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        header_cutover::HeaderMapping::Revised,
        Some(nodes),
    )
}

/// A complete frame has a single context. Default profile presence is
/// retained independently from its effective value.
pub fn validate(stream: &FilmStream, nodes: Nodes, limits: &TelexLimits) -> Result<(), Error> {
    validate_with_fields(stream, nodes, &[], limits)
}

fn validate_with_fields(
    stream: &FilmStream,
    nodes: Nodes,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<(), Error> {
    if stream.records.len() > limits.max_events {
        return Err(Error::Input("AES_LIMIT_EXCEEDED"));
    }
    film::validate_context(stream).map_err(Error::Film)?;
    let result = validate_records(
        &stream.records,
        &stream.profile,
        stream.projection.as_deref(),
        nodes,
        registered_fields,
        limits,
    );
    if !result.valid {
        return Err(Error::Aes(result.diagnostics));
    }
    Ok(())
}

/// Parse the Telex 2 wire syntax, retaining explicit context and canonicality.
/// Use [`read_telex`] to require a semantically valid stream.
pub fn parse_telex(text: &str, limits: &TelexLimits) -> Result<ParsedTelex, TelexSyntaxError> {
    parse_version(text, limits, "2", "telex.aes=2")
}

/// Report record diagnostics after successful Telex 2 syntax decoding.
pub fn validate_telex(
    text: &str,
    nodes: Nodes,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<ValidationResult, TelexSyntaxError> {
    let doc = parse_telex(text, limits)?;
    Ok(validate_records(
        &doc.records,
        &doc.profile,
        doc.projection.as_deref(),
        nodes,
        registered_fields,
        limits,
    ))
}

pub fn read_telex(text: &str, nodes: Nodes, limits: &TelexLimits) -> Result<FilmStream, Error> {
    let stream = parse_telex(text, limits).map_err(Error::Telex)?.into();
    validate(&stream, nodes, limits)?;
    Ok(stream)
}

/// Canonicalize a Telex 2 document without changing explicit context or record
/// order. Both the incoming syntax and the emitted text must fit the limits.
pub fn canonicalize_telex(
    text: &str,
    nodes: Nodes,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<String, Error> {
    let stream = FilmStream::from(parse_telex(text, limits).map_err(Error::Telex)?);
    let result = validate_records(
        &stream.records,
        &stream.profile,
        stream.projection.as_deref(),
        nodes,
        registered_fields,
        limits,
    );
    if !result.valid {
        if let Some(error) = result.diagnostics.iter().find_map(encode_limit_error) {
            return Err(Error::Write(error));
        }
        return Err(Error::Aes(result.diagnostics));
    }
    encode_validated_telex(&stream, limits)
}

pub fn write_telex(
    stream: &FilmStream,
    nodes: Nodes,
    limits: &TelexLimits,
) -> Result<String, Error> {
    write_telex_with_fields(stream, nodes, &[], limits)
}

/// Write Telex 2 with the caller’s registered AES extension fields.
pub fn write_telex_with_fields(
    stream: &FilmStream,
    nodes: Nodes,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<String, Error> {
    validate_with_fields(stream, nodes, registered_fields, limits)?;
    encode_validated_telex(stream, limits)
}

fn encode_validated_telex(stream: &FilmStream, limits: &TelexLimits) -> Result<String, Error> {
    encode_record_views_impl(
        &stream.records,
        stream.profile_explicit.then_some(stream.profile.as_str()),
        stream.projection.as_deref(),
        limits,
        false,
        "telex.aes=2",
    )
    .map_err(Error::Write)
}

pub fn read_film(
    bytes: &[u8],
    nodes: Nodes,
    physical: &FilmLimits,
    limits: &TelexLimits,
) -> Result<FilmStream, Error> {
    read_film_with_fields(bytes, nodes, &[], physical, limits)
}

/// Decode Film 2 and validate the recovered events with registered AES fields.
pub fn read_film_with_fields(
    bytes: &[u8],
    nodes: Nodes,
    registered_fields: &[&str],
    physical: &FilmLimits,
    limits: &TelexLimits,
) -> Result<FilmStream, Error> {
    let view =
        film::decode_film_view_with_layout(bytes, physical, limits, FilmLayout::Version2(nodes))
            .map_err(Error::Film)?;
    if view.records.len() > limits.max_events {
        return Err(Error::Input("AES_LIMIT_EXCEEDED"));
    }
    let stream = view.to_owned_unvalidated();
    validate_with_fields(&stream, nodes, registered_fields, limits)?;
    Ok(stream)
}

pub fn write_film(
    stream: &FilmStream,
    nodes: Nodes,
    physical: &FilmLimits,
    limits: &TelexLimits,
) -> Result<Vec<u8>, Error> {
    write_film_with_fields(stream, nodes, &[], physical, limits)
}

/// Validate the supplied events with registered AES fields before encoding Film 2.
pub fn write_film_with_fields(
    stream: &FilmStream,
    nodes: Nodes,
    registered_fields: &[&str],
    physical: &FilmLimits,
    limits: &TelexLimits,
) -> Result<Vec<u8>, Error> {
    validate_with_fields(stream, nodes, registered_fields, limits)?;
    film::encode_film_for_header_staging(stream, physical, limits, FilmLayout::Version2(nodes))
        .map_err(Error::Film)
}

pub fn integrity(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
    limits: &TelexLimits,
    nodes: Nodes,
) -> Result<AesIntegrityEncoding, AesIntegrityError> {
    encode_selected_integrity(records, options, limits, Some(nodes))
}

/// Bounded incremental input. No record is observable until the caller
/// closes the frame and the complete stream passes semantic validation.
pub struct Reader {
    carrier: Carrier,
    nodes: Nodes,
    physical: FilmLimits,
    limits: TelexLimits,
    data: Vec<u8>,
    failed: bool,
}
impl Reader {
    pub fn new(carrier: Carrier, nodes: Nodes, physical: FilmLimits, limits: TelexLimits) -> Self {
        Self {
            carrier,
            nodes,
            physical,
            limits,
            data: Vec::new(),
            failed: false,
        }
    }
    pub fn push(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let (cap, code) = match self.carrier {
            Carrier::Film => (
                self.physical
                    .max_input_bytes
                    .min(self.physical.max_buffered_bytes),
                "FILM_LIMIT_EXCEEDED",
            ),
            Carrier::Telex => (self.limits.max_input_bytes, "TELEX_LIMIT_EXCEEDED"),
        };
        if self.failed || bytes.len() > cap.saturating_sub(self.data.len()) {
            self.failed = true;
            self.data.clear();
            return Err(Error::Input(code));
        }
        self.data.extend_from_slice(bytes);
        Ok(())
    }
    pub fn finish(self) -> Result<FilmStream, Error> {
        if self.failed {
            return Err(Error::Input(match self.carrier {
                Carrier::Film => "FILM_LIMIT_EXCEEDED",
                Carrier::Telex => "TELEX_LIMIT_EXCEEDED",
            }));
        }
        match self.carrier {
            Carrier::Film => read_film(&self.data, self.nodes, &self.physical, &self.limits),
            Carrier::Telex => read_telex(
                std::str::from_utf8(&self.data).map_err(|_| Error::Input("TELEX_INVALID_UTF8"))?,
                self.nodes,
                &self.limits,
            ),
        }
    }
}

/// A validated owned AES frame. Retain the selected node vocabulary outside
/// the records so even an empty frame can be passed to the correct writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Events {
    stream: FilmStream,
    nodes: Nodes,
}
impl Events {
    pub fn import(stream: FilmStream, nodes: Nodes, limits: &TelexLimits) -> Result<Self, Error> {
        validate(&stream, nodes, limits)?;
        Ok(Self { stream, nodes })
    }
    #[must_use]
    pub fn nodes(&self) -> Nodes {
        self.nodes
    }
    #[must_use]
    pub fn stream(&self) -> &FilmStream {
        &self.stream
    }
    #[must_use]
    pub fn export(self) -> FilmStream {
        self.stream
    }
}
