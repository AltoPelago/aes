use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

pub mod film;
pub mod film_candidate_a {
    pub use crate::film::*;
}
pub mod film_candidate_b;
pub mod film_candidate_c;
pub mod header_cutover;
mod telex_incremental;
pub mod v2;

const VERSION_LINE: &str = "telex.aes=1";
const CORE_FIELDS: [&str; 11] = [
    "header",
    "path",
    "kind",
    "tag",
    "datatype",
    "generics",
    "clarifiers",
    "identity",
    "value",
    "origin",
    "span",
];
const VALUE_KINDS: [&str; 23] = [
    "StringLiteral",
    "NumberLiteral",
    "InfinityLiteral",
    "NaNLiteral",
    "NullLiteral",
    "BooleanLiteral",
    "ToggleLiteral",
    "HexLiteral",
    "RadixLiteral",
    "EncodingLiteral",
    "SeparatorLiteral",
    "SansaAddressLiteral",
    "DateLiteral",
    "TimeLiteral",
    "DateTimeLiteral",
    "WTCDateTimeLiteral",
    "ObjectNode",
    "ListNode",
    "TupleLiteral",
    "NodeLiteral",
    "CloneReference",
    "PointerReference",
    "SymbolicLiteral",
];

pub const TELEX_VERSION: &str = "1";
pub const COMPLETE_AES_PROFILE: &str = "aes.complete.v1";
pub const PARTIAL_AES_PROFILE: &str = "aes.partial.v1";
pub const AEON_DOCUMENT_PROJECTION: &str = "aeon.document.v1";
pub const AES_INTEGRITY_CONTRACT: &str = "aes.integrity.v1";
pub const AES_EVENT_CONTRACT: &str = "aes.events.v1";
pub const AES_CANONICAL_SEMANTIC_ORDER: &str = "aes.order.canonical-semantic.v1";
pub const AES_EXACT_ORDER: &str = "aes.order.exact.v1";
pub const AES_BODY_SCOPE: &str = "aes.scope.body.v1";
pub const AES_DOCUMENT_SCOPE: &str = "aes.scope.document.v1";
pub const AES_PROVENANCE_EXCLUDED: &str = "aes.provenance.excluded.v1";
pub const AES_PROVENANCE_INCLUDED: &str = "aes.provenance.included.v1";
pub const AES_DIGEST_SHA256: &str = "sha256";
pub const AES_SIGNATURE_CONTRACT: &str = "aes.signature.v1";
pub const AES_TRANSACTION_CONTRACT: &str = "aes.transaction.v1";
pub const AES_TRANSACTION_ENVELOPE: &str = "aes.transaction.envelope.v1";
pub const AES_TRANSACTION_INTEGRITY: &str = "aes.transaction.integrity.v1";
pub const AES_TRANSACTION_SIGNATURE: &str = "aes.transaction.signature.v1";
pub const AES_SCALAR_REPLACEMENT_APPLICATION: &str = "aes.application.asp.scalar-replacement.v1";
pub const AES_ASP_TARGET: &str = "aes.target.asp.v1";
pub const AES_ASP_REVISION_PRECONDITION: &str = "aes.precondition.asp-revision.v1";
pub const AES_IDENTITY_PREPARATION: &str = "aes.preparation.identity.v1";
pub const AES_SOURCE_BACKED_PREPARATION: &str = "aes.preparation.source-backed.v1";
pub const AES_HOST_AUTHORIZATION: &str = "aes.authorization.host-context.v1";
pub const AES_LIMITS_CLAIM: &str = "aes.limits.claim.v1";

const INTEGRITY_DOMAIN: &[u8] = b"aes.integrity.v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"aes.signature.v1\0";
const TRANSACTION_DOMAIN: &[u8] = b"aes.transaction.integrity.v1\0";
const TRANSACTION_SIGNATURE_DOMAIN: &[u8] = b"aes.transaction.signature.v1\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TelexLimits {
    pub max_input_bytes: usize,
    pub max_line_bytes: usize,
    pub max_fields_per_event: usize,
    pub max_events: usize,
    pub max_decoded_payload_bytes: usize,
    pub max_path_depth: usize,
    pub max_path_characters: usize,
    pub max_attribute_depth: usize,
    pub max_value_nesting_depth: usize,
    pub max_string_codepoints: usize,
    pub max_key_segment_codepoints: usize,
    pub max_list_items: usize,
    pub max_tuple_items: usize,
    pub max_generic_depth: usize,
    pub max_generic_arguments: usize,
    pub max_clarifier_values: usize,
    pub max_datatype_components: usize,
}

impl Default for TelexLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 67_108_864,
            max_line_bytes: 1_048_576,
            max_fields_per_event: 64,
            max_events: 100_000,
            max_decoded_payload_bytes: 33_554_432,
            max_path_depth: 1_024,
            max_path_characters: 8_192,
            max_attribute_depth: 1,
            max_value_nesting_depth: 256,
            max_string_codepoints: 1_048_576,
            max_key_segment_codepoints: 1_024,
            max_list_items: 65_536,
            max_tuple_items: 65_536,
            max_generic_depth: 2,
            max_generic_arguments: 32,
            max_clarifier_values: 1,
            max_datatype_components: 64,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelexRecord {
    fields: Vec<(String, String)>,
    datatype: Option<DatatypeDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AesEventAddress {
    Header(AesCanonicalPath),
    Path(AesCanonicalPath),
}

/// An absolute canonical AES event path with reusable structural evidence.
///
/// Values can only be created by validating a rendered path or by appending
/// canonical segments. Typed producers can therefore carry path structure
/// into AES validation without asking the validator to parse the same path a
/// second time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesCanonicalPath {
    rendered: String,
    tail: Option<Arc<PathNode>>,
    depth: usize,
    fingerprint: u64,
}

impl AesCanonicalPath {
    /// Validate and retain an already-rendered absolute canonical path.
    pub fn parse(rendered: String) -> Result<Self, String> {
        let details = parse_canonical_data_path(&rendered)?;
        let depth = details.segments.len();
        let mut tail = None;
        for segment in details.segments {
            tail = Some(Arc::new(PathNode::new(tail, segment)));
        }
        let fingerprint = canonical_path_fingerprint(&rendered);
        Ok(Self {
            rendered,
            tail,
            depth,
            fingerprint,
        })
    }

    /// Start a path at the absolute root. The root itself is not a valid event
    /// address, but it is the base for segment-oriented construction.
    #[must_use]
    pub fn root() -> Self {
        Self::root_with_capacity(1)
    }

    /// Start a path at the absolute root with space reserved for its rendered
    /// representation.
    #[must_use]
    pub fn root_with_capacity(capacity: usize) -> Self {
        let mut rendered = String::with_capacity(capacity.max(1));
        rendered.push('$');
        Self {
            rendered,
            tail: None,
            depth: 0,
            fingerprint: canonical_path_fingerprint("$"),
        }
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.rendered
    }

    pub fn push_member(&mut self, member: &str) -> Result<(), String> {
        self.push_named_segment(Segment::Member, member)
    }

    pub fn push_attribute(&mut self, member: &str) -> Result<(), String> {
        self.push_named_segment(Segment::Attribute, member)
    }

    pub fn push_index(&mut self, index: usize) {
        let suffix_start = self.rendered.len();
        self.rendered.push('[');
        self.rendered.push_str(&index.to_string());
        self.rendered.push(']');
        self.fingerprint = extend_canonical_path_fingerprint(
            self.fingerprint,
            &self.rendered.as_bytes()[suffix_start..],
        );
        self.push_segment(ParsedSegment {
            kind: Segment::Index,
            prefix_end: self.rendered.len(),
            member_codepoints: None,
        });
    }

    fn push_named_segment(&mut self, segment: Segment, member: &str) -> Result<(), String> {
        let suffix_start = self.rendered.len();
        match segment {
            Segment::Member => self.rendered.push('.'),
            Segment::Attribute => self.rendered.push_str(".@."),
            Segment::Index => unreachable!("named path segments cannot be indices"),
        }
        if valid_bare_member(member) {
            self.rendered.push_str(member);
        } else {
            self.rendered.push('[');
            self.rendered.push_str(&canonical_json_string(member));
            self.rendered.push(']');
        }
        self.fingerprint = extend_canonical_path_fingerprint(
            self.fingerprint,
            &self.rendered.as_bytes()[suffix_start..],
        );
        self.push_segment(ParsedSegment {
            kind: segment,
            prefix_end: self.rendered.len(),
            member_codepoints: Some(member.chars().count()),
        });
        Ok(())
    }

    fn push_segment(&mut self, segment: ParsedSegment) {
        self.tail = Some(Arc::new(PathNode::new(self.tail.take(), segment)));
        self.depth = self.depth.saturating_add(1);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AesValueKind {
    StringLiteral,
    NumberLiteral,
    InfinityLiteral,
    NaNLiteral,
    NullLiteral,
    BooleanLiteral,
    ToggleLiteral,
    HexLiteral,
    RadixLiteral,
    EncodingLiteral,
    SeparatorLiteral,
    SymbolicLiteral,
    SansaAddressLiteral,
    DateLiteral,
    TimeLiteral,
    DateTimeLiteral,
    WtcDateTimeLiteral,
    ObjectNode,
    ListNode,
    TupleLiteral,
    NodeLiteral,
    CloneReference,
    PointerReference,
}

impl AesValueKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StringLiteral => "StringLiteral",
            Self::NumberLiteral => "NumberLiteral",
            Self::InfinityLiteral => "InfinityLiteral",
            Self::NaNLiteral => "NaNLiteral",
            Self::NullLiteral => "NullLiteral",
            Self::BooleanLiteral => "BooleanLiteral",
            Self::ToggleLiteral => "ToggleLiteral",
            Self::HexLiteral => "HexLiteral",
            Self::RadixLiteral => "RadixLiteral",
            Self::EncodingLiteral => "EncodingLiteral",
            Self::SeparatorLiteral => "SeparatorLiteral",
            Self::SymbolicLiteral => "SymbolicLiteral",
            Self::SansaAddressLiteral => "SansaAddressLiteral",
            Self::DateLiteral => "DateLiteral",
            Self::TimeLiteral => "TimeLiteral",
            Self::DateTimeLiteral => "DateTimeLiteral",
            Self::WtcDateTimeLiteral => "WTCDateTimeLiteral",
            Self::ObjectNode => "ObjectNode",
            Self::ListNode => "ListNode",
            Self::TupleLiteral => "TupleLiteral",
            Self::NodeLiteral => "NodeLiteral",
            Self::CloneReference => "CloneReference",
            Self::PointerReference => "PointerReference",
        }
    }
}

/// A typed AES event for producers that already hold canonical event
/// components and do not need Telex's extensible name/value record model.
///
/// Typed records still pass through the complete AES semantic validator and
/// every configured limit before canonical wire encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesEventRecord {
    pub address: AesEventAddress,
    pub kind: AesValueKind,
    pub tag: Option<String>,
    pub datatype: Option<DatatypeDescriptor>,
    pub identity: Option<String>,
    pub value: Option<String>,
    pub origin: Option<String>,
    pub span: Option<String>,
}

impl AesEventRecord {
    #[must_use]
    pub const fn new(address: AesEventAddress, kind: AesValueKind) -> Self {
        Self {
            address,
            kind,
            tag: None,
            datatype: None,
            identity: None,
            value: None,
            origin: None,
            span: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatatypeDescriptor {
    pub datatype: String,
    pub generics: Vec<GenericArgument>,
    pub clarifiers: Vec<DatatypeClarifier>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenericArgument {
    Datatype(DatatypeDescriptor),
    /// Historical Film tag 02 payload retained for provisional physical
    /// decoding. Invalid at every completed AES/Telex/Film validation boundary.
    NumberLiteral(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClarifierKind {
    StringLiteral,
    NumberLiteral,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatatypeClarifier {
    pub kind: ClarifierKind,
    pub value: String,
}

impl TelexRecord {
    #[must_use]
    pub fn new(fields: Vec<(String, String)>) -> Self {
        let datatype = fields
            .iter()
            .find(|(name, _)| name == "datatype")
            .map(|(_, datatype)| DatatypeDescriptor {
                datatype: datatype.clone(),
                generics: Vec::new(),
                clarifiers: Vec::new(),
            });
        Self { fields, datatype }
    }

    #[must_use]
    pub fn with_datatype(mut fields: Vec<(String, String)>, datatype: DatatypeDescriptor) -> Self {
        if let Some((_, name)) = fields.iter_mut().find(|(name, _)| name == "datatype") {
            *name = datatype.datatype.clone();
        } else {
            fields.push(("datatype".to_owned(), datatype.datatype.clone()));
        }
        Self {
            fields,
            datatype: Some(datatype),
        }
    }

    #[must_use]
    pub fn fields(&self) -> &[(String, String)] {
        &self.fields
    }

    #[must_use]
    pub fn datatype(&self) -> Option<&DatatypeDescriptor> {
        self.datatype.as_ref()
    }

    #[must_use]
    pub fn get(&self, field: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(name, _)| name == field)
            .map(|(_, value)| value.as_str())
    }

    #[must_use]
    pub fn contains(&self, field: &str) -> bool {
        self.get(field).is_some()
    }
}

pub(crate) trait RecordView {
    const FIXED_CORE_FIELDS: bool;

    fn field_count(&self) -> usize;
    fn get(&self, field: &str) -> Option<&str>;
    fn datatype(&self) -> Option<&DatatypeDescriptor>;
    fn visit_fields<'a>(&'a self, visitor: &mut dyn FnMut(&'a str, &'a str));

    fn fixed_core_fields<'a>(
        &'a self,
        datatype: Option<&'a str>,
    ) -> [(&'static str, Option<&'a str>); 9] {
        [
            ("header", self.get("header")),
            ("path", self.get("path")),
            ("kind", self.get("kind")),
            ("tag", self.get("tag")),
            ("datatype", datatype),
            ("identity", self.get("identity")),
            ("value", self.get("value")),
            ("origin", self.get("origin")),
            ("span", self.get("span")),
        ]
    }

    fn canonical_path(&self) -> Option<&AesCanonicalPath> {
        None
    }

    fn canonical_path_evidence(&self) -> Option<CanonicalPathEvidence<'_>> {
        None
    }

    fn contains(&self, field: &str) -> bool {
        self.get(field).is_some()
    }

    fn validate_encode_field_structure(&self) -> Result<(), TelexEncodeError> {
        Ok(())
    }
}

impl RecordView for TelexRecord {
    const FIXED_CORE_FIELDS: bool = false;

    fn field_count(&self) -> usize {
        self.fields.len()
    }

    fn get(&self, field: &str) -> Option<&str> {
        Self::get(self, field)
    }

    fn datatype(&self) -> Option<&DatatypeDescriptor> {
        Self::datatype(self)
    }

    fn visit_fields<'a>(&'a self, visitor: &mut dyn FnMut(&'a str, &'a str)) {
        for (field, value) in &self.fields {
            visitor(field, value);
        }
    }

    fn validate_encode_field_structure(&self) -> Result<(), TelexEncodeError> {
        for (field_index, (field, _)) in self.fields.iter().enumerate() {
            if !valid_field_name(field) {
                return Err(TelexEncodeError::new(format!(
                    "Invalid Telex field name: {field}"
                )));
            }
            if self.fields[..field_index]
                .iter()
                .any(|(existing, _)| existing == field)
            {
                return Err(TelexEncodeError::new(format!(
                    "Duplicate Telex field: {field}"
                )));
            }
        }
        Ok(())
    }
}

impl RecordView for AesEventRecord {
    const FIXED_CORE_FIELDS: bool = true;

    fn field_count(&self) -> usize {
        2 + usize::from(self.tag.is_some())
            + usize::from(self.datatype.is_some())
            + usize::from(self.identity.is_some())
            + usize::from(self.value.is_some())
            + usize::from(self.origin.is_some())
            + usize::from(self.span.is_some())
    }

    fn get(&self, field: &str) -> Option<&str> {
        match field {
            "header" => match &self.address {
                AesEventAddress::Header(address) => Some(address.as_str()),
                AesEventAddress::Path(_) => None,
            },
            "path" => match &self.address {
                AesEventAddress::Path(address) => Some(address.as_str()),
                AesEventAddress::Header(_) => None,
            },
            "kind" => Some(self.kind.as_str()),
            "tag" => self.tag.as_deref(),
            "datatype" => self.datatype.as_ref().map(|value| value.datatype.as_str()),
            "identity" => self.identity.as_deref(),
            "value" => self.value.as_deref(),
            "origin" => self.origin.as_deref(),
            "span" => self.span.as_deref(),
            _ => None,
        }
    }

    fn datatype(&self) -> Option<&DatatypeDescriptor> {
        self.datatype.as_ref()
    }

    fn canonical_path(&self) -> Option<&AesCanonicalPath> {
        match &self.address {
            AesEventAddress::Header(path) | AesEventAddress::Path(path) => Some(path),
        }
    }

    fn visit_fields<'a>(&'a self, visitor: &mut dyn FnMut(&'a str, &'a str)) {
        match &self.address {
            AesEventAddress::Header(address) => visitor("header", address.as_str()),
            AesEventAddress::Path(address) => visitor("path", address.as_str()),
        }
        visitor("kind", self.kind.as_str());
        if let Some(tag) = &self.tag {
            visitor("tag", tag);
        }
        if let Some(datatype) = &self.datatype {
            visitor("datatype", datatype.datatype.as_str());
        }
        if let Some(identity) = &self.identity {
            visitor("identity", identity);
        }
        if let Some(value) = &self.value {
            visitor("value", value);
        }
        if let Some(origin) = &self.origin {
            visitor("origin", origin);
        }
        if let Some(span) = &self.span {
            visitor("span", span);
        }
    }

    fn fixed_core_fields<'a>(
        &'a self,
        datatype: Option<&'a str>,
    ) -> [(&'static str, Option<&'a str>); 9] {
        let (header, path) = match &self.address {
            AesEventAddress::Header(address) => (Some(address.as_str()), None),
            AesEventAddress::Path(address) => (None, Some(address.as_str())),
        };
        [
            ("header", header),
            ("path", path),
            ("kind", Some(self.kind.as_str())),
            ("tag", self.tag.as_deref()),
            ("datatype", datatype),
            ("identity", self.identity.as_deref()),
            ("value", self.value.as_deref()),
            ("origin", self.origin.as_deref()),
            ("span", self.span.as_deref()),
        ]
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesSourceArtifact {
    pub origin: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesProvenanceDiagnostic {
    pub code: &'static str,
    pub message: String,
    pub record: Option<usize>,
    pub field: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesProvenanceAudit {
    pub valid: bool,
    pub complete: bool,
    pub verified_origins: Vec<String>,
    pub missing_origins: Vec<String>,
    pub diagnostics: Vec<AesProvenanceDiagnostic>,
}

/// Audit record-local provenance against exact caller-retained source bytes.
/// Missing artifacts remain an incomplete observation unless the caller makes
/// availability mandatory for a source-backed operation.
#[must_use]
pub fn audit_aes_source_provenance(
    records: &[TelexRecord],
    artifacts: &[AesSourceArtifact],
    require_all_records: bool,
    require_available: bool,
) -> AesProvenanceAudit {
    enum ArtifactState<'a> {
        Missing,
        Invalid,
        Verified(&'a str),
    }

    let mut states = HashMap::<String, ArtifactState<'_>>::new();
    let mut verified_origins = Vec::new();
    let mut missing_origins = Vec::new();
    let mut diagnostics = Vec::new();
    let mut complete = true;

    for (index, record) in records.iter().enumerate() {
        let Some(origin) = record.get("origin") else {
            if require_all_records {
                complete = false;
                diagnostics.push(provenance_diagnostic(
                    "AES_SOURCE_REQUIRED",
                    "Source-backed preparation requires origin on every payload record.",
                    index,
                    "origin",
                ));
            }
            continue;
        };
        if !valid_origin(origin) {
            diagnostics.push(provenance_diagnostic(
                "AES_INVALID_ORIGIN",
                "Origin is not a canonical AES v1 source digest.",
                index,
                "origin",
            ));
            continue;
        }
        if !states.contains_key(origin) {
            let state = match artifacts.iter().find(|artifact| artifact.origin == origin) {
                None => {
                    complete = false;
                    missing_origins.push(origin.to_owned());
                    if require_available {
                        diagnostics.push(provenance_diagnostic(
                            "AES_SOURCE_REQUIRED",
                            format!("Exact source artifact '{origin}' is unavailable."),
                            index,
                            "origin",
                        ));
                    }
                    ArtifactState::Missing
                }
                Some(artifact) => {
                    let actual = format!("sha256:{}", lower_hex(&Sha256::digest(&artifact.bytes)));
                    if actual != origin {
                        diagnostics.push(provenance_diagnostic(
                            "AES_ORIGIN_MISMATCH",
                            "Retained source bytes do not match the declared origin.",
                            index,
                            "origin",
                        ));
                        ArtifactState::Invalid
                    } else if let Ok(source) = std::str::from_utf8(&artifact.bytes) {
                        verified_origins.push(origin.to_owned());
                        ArtifactState::Verified(source)
                    } else {
                        diagnostics.push(provenance_diagnostic(
                            "AES_SOURCE_INVALID_UTF8",
                            "Retained source artifact is not valid UTF-8.",
                            index,
                            "origin",
                        ));
                        ArtifactState::Invalid
                    }
                }
            };
            states.insert(origin.to_owned(), state);
        }
        let Some(span) = record.get("span") else {
            continue;
        };
        let Some(ArtifactState::Verified(source)) = states.get(origin) else {
            continue;
        };
        let Some((start, end)) = source_span(span) else {
            diagnostics.push(provenance_diagnostic(
                "AES_INVALID_SPAN",
                "Span syntax or ordering is invalid.",
                index,
                "span",
            ));
            continue;
        };
        if end > source.len() || !source.is_char_boundary(start) || !source.is_char_boundary(end) {
            diagnostics.push(provenance_diagnostic(
                "AES_INVALID_SPAN",
                "Span exceeds the retained source artifact or splits a UTF-8 scalar.",
                index,
                "span",
            ));
        }
    }

    AesProvenanceAudit {
        valid: diagnostics.is_empty(),
        complete,
        verified_origins,
        missing_origins,
        diagnostics,
    }
}

fn source_span(span: &str) -> Option<(usize, usize)> {
    if !valid_span(span) {
        return None;
    }
    let (start, end) = span.split_once(':')?;
    Some((start.parse().ok()?, end.parse().ok()?))
}

fn provenance_diagnostic(
    code: &'static str,
    message: impl Into<String>,
    record: usize,
    field: &'static str,
) -> AesProvenanceDiagnostic {
    AesProvenanceDiagnostic {
        code,
        message: message.into(),
        record: Some(record),
        field: Some(field),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityValue {
    Null,
    String(String),
    List(Vec<IntegrityValue>),
    Map(Vec<(String, IntegrityValue)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesIntegrityOptions {
    pub profile: String,
    pub projection: Option<String>,
    pub ordering: String,
    pub scope: String,
    pub provenance: String,
    pub digest: String,
    pub registered_fields: Vec<String>,
}

impl AesIntegrityOptions {
    #[must_use]
    pub fn new(ordering: &str, scope: &str, provenance: &str) -> Self {
        Self {
            profile: COMPLETE_AES_PROFILE.to_owned(),
            projection: None,
            ordering: ordering.to_owned(),
            scope: scope.to_owned(),
            provenance: provenance.to_owned(),
            digest: AES_DIGEST_SHA256.to_owned(),
            registered_fields: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesIntegrityEncoding {
    pub input: IntegrityValue,
    pub records: Vec<TelexRecord>,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesIntegrityDigest {
    pub input: IntegrityValue,
    pub records: Vec<TelexRecord>,
    pub bytes: Vec<u8>,
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesSignatureInput {
    pub context: IntegrityValue,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesIntegrityError {
    pub code: &'static str,
    pub detail: String,
}

impl fmt::Display for AesIntegrityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for AesIntegrityError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionApplication {
    pub contract: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionTarget {
    pub contract: String,
    pub id: String,
    pub boundary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionPrecondition {
    pub contract: String,
    pub scope: String,
    pub revision: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionPreparation {
    pub contract: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionAuthorization {
    pub contract: String,
    pub context: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionLimitsClaim {
    pub contract: String,
    pub id: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionContainerAssertion {
    pub path: String,
    pub payload_direct_item_count: String,
    pub result_direct_item_count: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionAssertions {
    pub event_count: String,
    pub containers: Vec<AesTransactionContainerAssertion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionIntegrityPolicy {
    pub contract: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionBody {
    pub transaction: String,
    pub id: String,
    pub intent: String,
    pub attempt: String,
    pub events: String,
    pub profile: String,
    pub projection: Option<String>,
    pub ordering: String,
    pub application: AesTransactionApplication,
    pub target: AesTransactionTarget,
    pub preconditions: Vec<AesTransactionPrecondition>,
    pub preparation: AesTransactionPreparation,
    pub authorization: AesTransactionAuthorization,
    pub limits: AesTransactionLimitsClaim,
    pub assertions: AesTransactionAssertions,
    pub records: Vec<TelexRecord>,
    pub integrity: AesTransactionIntegrityPolicy,
    pub extensions: Vec<(String, IntegrityValue)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionSignatureEntry {
    pub signature: String,
    pub algorithm: String,
    pub key_id: String,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionEvidence {
    pub integrity: String,
    pub digest: String,
    pub hash: String,
    pub signatures: Vec<AesTransactionSignatureEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionEnvelope {
    pub envelope: String,
    pub body: AesTransactionBody,
    pub evidence: Option<AesTransactionEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionDiagnostic {
    pub code: &'static str,
    pub message: String,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionValidation {
    pub valid: bool,
    pub evidence_verified: bool,
    pub diagnostics: Vec<AesTransactionDiagnostic>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AesTransactionSupport {
    pub applications: Vec<String>,
    pub targets: Vec<String>,
    pub preconditions: Vec<String>,
    pub preparations: Vec<String>,
    pub authorizations: Vec<String>,
    pub limit_sets: Vec<String>,
    pub integrity_contracts: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionInspection {
    pub valid: bool,
    pub supported: bool,
    pub evidence_verified: bool,
    pub provenance_verified: Option<bool>,
    pub ready_for_authorization: bool,
    pub actionable: bool,
    pub diagnostics: Vec<AesTransactionDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionDigest {
    pub bytes: Vec<u8>,
    pub algorithm: String,
    pub digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AesTransactionError {
    pub code: &'static str,
    pub detail: String,
    pub diagnostics: Vec<AesTransactionDiagnostic>,
}

impl fmt::Display for AesTransactionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for AesTransactionError {}

pub fn encode_aes_integrity(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
) -> Result<AesIntegrityEncoding, AesIntegrityError> {
    encode_aes_integrity_with_limits(records, options, &TelexLimits::default())
}

pub fn encode_aes_integrity_with_limits(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
    limits: &TelexLimits,
) -> Result<AesIntegrityEncoding, AesIntegrityError> {
    encode_selected_integrity(records, options, limits, None)
}

fn encode_selected_integrity(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
    limits: &TelexLimits,
    nodes: Option<v2::Nodes>,
) -> Result<AesIntegrityEncoding, AesIntegrityError> {
    require_integrity_identifier(&options.ordering, "ordering")?;
    require_integrity_identifier(&options.scope, "scope")?;
    require_integrity_identifier(&options.provenance, "provenance")?;
    if options.ordering != AES_CANONICAL_SEMANTIC_ORDER && options.ordering != AES_EXACT_ORDER {
        return Err(integrity_error(
            "AES_INTEGRITY_UNSUPPORTED_ORDERING",
            format!(
                "Unsupported AES integrity ordering policy '{}'.",
                options.ordering
            ),
        ));
    }
    if options.scope != AES_BODY_SCOPE && options.scope != AES_DOCUMENT_SCOPE {
        return Err(integrity_error(
            "AES_INTEGRITY_UNSUPPORTED_SCOPE",
            format!("Unsupported AES integrity scope '{}'.", options.scope),
        ));
    }
    if options.provenance != AES_PROVENANCE_EXCLUDED
        && options.provenance != AES_PROVENANCE_INCLUDED
    {
        return Err(integrity_error(
            "AES_INTEGRITY_UNSUPPORTED_PROVENANCE",
            format!(
                "Unsupported AES integrity provenance policy '{}'.",
                options.provenance
            ),
        ));
    }
    if options.digest != AES_DIGEST_SHA256 {
        return Err(integrity_error(
            "AES_INTEGRITY_UNSUPPORTED_DIGEST",
            format!("Unsupported AES digest identifier '{}'.", options.digest),
        ));
    }
    if options.scope == AES_DOCUMENT_SCOPE
        && options.projection.as_deref() != Some(AEON_DOCUMENT_PROJECTION)
    {
        return Err(integrity_error(
            "AES_INTEGRITY_UNSUPPORTED_SCOPE",
            format!(
                "Scope '{AES_DOCUMENT_SCOPE}' requires projection '{AEON_DOCUMENT_PROJECTION}'."
            ),
        ));
    }

    let registered = options
        .registered_fields
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let validation = validate_selected(
        records,
        &options.profile,
        options.projection.as_deref(),
        &registered,
        limits,
        header_cutover::HeaderMapping::Revised,
        nodes,
    );
    if !validation.valid {
        return Err(integrity_error(
            "AES_INTEGRITY_INVALID_LOGICAL_VALUE",
            "AES integrity input is not valid under its selected event context.",
        ));
    }

    let mut covered = records
        .iter()
        .filter(|record| options.scope == AES_DOCUMENT_SCOPE || record.contains("path"))
        .cloned()
        .collect::<Vec<_>>();
    if options.ordering == AES_CANONICAL_SEMANTIC_ORDER {
        assert_unique_integrity_addresses(&covered)?;
        covered.sort_by(compare_integrity_record_addresses);
    }
    let logical_records = covered
        .iter()
        .map(|record| integrity_record_value(record, &options.provenance))
        .collect::<Vec<_>>();
    let input = IntegrityValue::Map(vec![
        integrity_member("integrity", AES_INTEGRITY_CONTRACT),
        integrity_member("events", AES_EVENT_CONTRACT),
        integrity_member("profile", &options.profile),
        (
            "projection".to_owned(),
            options
                .projection
                .as_ref()
                .map_or(IntegrityValue::Null, |value| {
                    IntegrityValue::String(value.clone())
                }),
        ),
        integrity_member("ordering", &options.ordering),
        integrity_member("scope", &options.scope),
        integrity_member("provenance", &options.provenance),
        integrity_member("digest", &options.digest),
        ("records".to_owned(), IntegrityValue::List(logical_records)),
    ]);
    let mut bytes = Vec::from(INTEGRITY_DOMAIN);
    encode_integrity_value_into(&input, &mut bytes)?;
    Ok(AesIntegrityEncoding {
        input,
        records: covered,
        bytes,
    })
}

pub fn compute_aes_integrity_digest(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
) -> Result<AesIntegrityDigest, AesIntegrityError> {
    compute_aes_integrity_digest_with_limits(records, options, &TelexLimits::default())
}

pub fn compute_aes_integrity_digest_with_limits(
    records: &[TelexRecord],
    options: &AesIntegrityOptions,
    limits: &TelexLimits,
) -> Result<AesIntegrityDigest, AesIntegrityError> {
    let encoded = encode_aes_integrity_with_limits(records, options, limits)?;
    let digest = Sha256::digest(&encoded.bytes);
    Ok(AesIntegrityDigest {
        input: encoded.input,
        records: encoded.records,
        bytes: encoded.bytes,
        algorithm: AES_DIGEST_SHA256.to_owned(),
        digest: lower_hex(&digest),
    })
}

pub fn verify_aes_integrity_digest(
    records: &[TelexRecord],
    expected: &str,
    options: &AesIntegrityOptions,
) -> Result<bool, AesIntegrityError> {
    verify_aes_integrity_digest_with_limits(records, expected, options, &TelexLimits::default())
}

pub fn verify_aes_integrity_digest_with_limits(
    records: &[TelexRecord],
    expected: &str,
    options: &AesIntegrityOptions,
    limits: &TelexLimits,
) -> Result<bool, AesIntegrityError> {
    if !is_lower_sha256(expected) {
        return Err(integrity_error(
            "AES_INTEGRITY_DIGEST_MISMATCH",
            "Expected AES integrity digest must be 64 lowercase hexadecimal digits.",
        ));
    }
    Ok(compute_aes_integrity_digest_with_limits(records, options, limits)?.digest == expected)
}

pub fn encode_aes_signature_input(
    digest: &str,
    algorithm: &str,
    key_id: &str,
) -> Result<AesSignatureInput, AesIntegrityError> {
    if !is_lower_sha256(digest) || algorithm.is_empty() || key_id.is_empty() {
        return Err(integrity_error(
            "AES_SIGNATURE_CONTEXT_INVALID",
            "AES signature context requires a canonical SHA-256 digest and non-empty alg and kid strings.",
        ));
    }
    let context = IntegrityValue::Map(vec![
        integrity_member("signature", AES_SIGNATURE_CONTRACT),
        integrity_member("integrity", AES_INTEGRITY_CONTRACT),
        integrity_member("digest", AES_DIGEST_SHA256),
        integrity_member("hash", digest),
        integrity_member("alg", algorithm),
        integrity_member("kid", key_id),
    ]);
    let mut bytes = Vec::from(SIGNATURE_DOMAIN);
    encode_integrity_value_into(&context, &mut bytes)?;
    Ok(AesSignatureInput { context, bytes })
}

pub fn encode_aes_integrity_value(value: &IntegrityValue) -> Result<Vec<u8>, AesIntegrityError> {
    let mut bytes = Vec::new();
    encode_integrity_value_into(value, &mut bytes)?;
    Ok(bytes)
}

fn integrity_record_value(record: &TelexRecord, provenance: &str) -> IntegrityValue {
    let mut fields = record
        .fields()
        .iter()
        .filter(|(field, _)| {
            provenance == AES_PROVENANCE_INCLUDED || (field != "origin" && field != "span")
        })
        .map(|(field, value)| (field.clone(), IntegrityValue::String(value.clone())))
        .collect::<Vec<_>>();
    if let Some(datatype) = record.datatype() {
        fields.retain(|(field, _)| field != "generics" && field != "clarifiers");
        fields.push((
            "generics".to_owned(),
            IntegrityValue::List(
                datatype
                    .generics
                    .iter()
                    .map(integrity_generic_value)
                    .collect(),
            ),
        ));
        fields.push((
            "clarifiers".to_owned(),
            IntegrityValue::List(
                datatype
                    .clarifiers
                    .iter()
                    .map(integrity_clarifier_value)
                    .collect(),
            ),
        ));
    }
    IntegrityValue::Map(fields)
}

fn integrity_datatype_value(datatype: &DatatypeDescriptor) -> IntegrityValue {
    IntegrityValue::Map(vec![
        integrity_member("datatype", &datatype.datatype),
        (
            "generics".to_owned(),
            IntegrityValue::List(
                datatype
                    .generics
                    .iter()
                    .map(integrity_generic_value)
                    .collect(),
            ),
        ),
        (
            "clarifiers".to_owned(),
            IntegrityValue::List(
                datatype
                    .clarifiers
                    .iter()
                    .map(integrity_clarifier_value)
                    .collect(),
            ),
        ),
    ])
}

fn integrity_generic_value(argument: &GenericArgument) -> IntegrityValue {
    match argument {
        GenericArgument::Datatype(datatype) => integrity_datatype_value(datatype),
        GenericArgument::NumberLiteral(value) => IntegrityValue::Map(vec![
            integrity_member("kind", "NumberLiteral"),
            integrity_member("value", value),
        ]),
    }
}

fn integrity_clarifier_value(clarifier: &DatatypeClarifier) -> IntegrityValue {
    let kind = match clarifier.kind {
        ClarifierKind::StringLiteral => "StringLiteral",
        ClarifierKind::NumberLiteral => "NumberLiteral",
    };
    IntegrityValue::Map(vec![
        integrity_member("kind", kind),
        integrity_member("value", &clarifier.value),
    ])
}

fn encode_integrity_value_into(
    value: &IntegrityValue,
    output: &mut Vec<u8>,
) -> Result<(), AesIntegrityError> {
    match value {
        IntegrityValue::Null => output.push(b'n'),
        IntegrityValue::String(value) => {
            output.extend_from_slice(format!("s{}:", value.len()).as_bytes());
            output.extend_from_slice(value.as_bytes());
        }
        IntegrityValue::List(values) => {
            output.extend_from_slice(format!("l{}:", values.len()).as_bytes());
            for value in values {
                encode_integrity_value_into(value, output)?;
            }
        }
        IntegrityValue::Map(entries) => {
            let mut ordered = entries.iter().collect::<Vec<_>>();
            ordered.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            for pair in ordered.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(integrity_error(
                        "AES_INTEGRITY_INVALID_LOGICAL_VALUE",
                        format!("Duplicate AES integrity map key '{}'.", pair[0].0),
                    ));
                }
            }
            output.extend_from_slice(format!("m{}:", ordered.len()).as_bytes());
            for (key, value) in ordered {
                encode_integrity_value_into(&IntegrityValue::String(key.clone()), output)?;
                encode_integrity_value_into(value, output)?;
            }
        }
    }
    Ok(())
}

fn assert_unique_integrity_addresses(records: &[TelexRecord]) -> Result<(), AesIntegrityError> {
    let mut seen = HashSet::new();
    for record in records {
        let (field, address) = if let Some(header) = record.get("header") {
            ("header", header)
        } else {
            ("path", record.get("path").unwrap_or_default())
        };
        if !seen.insert(format!("{field}\0{address}")) {
            return Err(integrity_error(
                "AES_INTEGRITY_AMBIGUOUS_CANONICAL_ORDER",
                format!("Canonical-semantic ordering requires unique {field} address '{address}'."),
            ));
        }
    }
    Ok(())
}

fn compare_integrity_record_addresses(left: &TelexRecord, right: &TelexRecord) -> Ordering {
    let left_header = left.contains("header");
    let right_header = right.contains("header");
    match (left_header, right_header) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => {
            let field = if left_header { "header" } else { "path" };
            left.get(field)
                .unwrap_or_default()
                .as_bytes()
                .cmp(right.get(field).unwrap_or_default().as_bytes())
        }
    }
}

fn integrity_member(key: &str, value: &str) -> (String, IntegrityValue) {
    (key.to_owned(), IntegrityValue::String(value.to_owned()))
}

fn require_integrity_identifier(value: &str, label: &str) -> Result<(), AesIntegrityError> {
    if value.is_empty() {
        return Err(integrity_error(
            "AES_INTEGRITY_CONTEXT_REQUIRED",
            format!("AES integrity {label} must be an explicit non-empty identifier."),
        ));
    }
    Ok(())
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

fn integrity_error(code: &'static str, detail: impl Into<String>) -> AesIntegrityError {
    AesIntegrityError {
        code,
        detail: detail.into(),
    }
}

pub fn validate_aes_transaction_body(
    body: &AesTransactionBody,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
) -> AesTransactionValidation {
    validate_aes_transaction_body_with_limits(
        body,
        registered_fields,
        registered_event_fields,
        &TelexLimits::default(),
    )
}

pub fn validate_aes_transaction_body_with_limits(
    body: &AesTransactionBody,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    limits: &TelexLimits,
) -> AesTransactionValidation {
    let mut diagnostics = Vec::new();
    transaction_exact(
        &body.transaction,
        AES_TRANSACTION_CONTRACT,
        "transaction",
        &mut diagnostics,
    );
    transaction_exact(&body.events, AES_EVENT_CONTRACT, "events", &mut diagnostics);
    transaction_exact(
        &body.ordering,
        AES_EXACT_ORDER,
        "ordering",
        &mut diagnostics,
    );
    for (path, value) in [
        ("id", body.id.as_str()),
        ("intent", body.intent.as_str()),
        ("attempt", body.attempt.as_str()),
        ("profile", body.profile.as_str()),
        ("application.contract", body.application.contract.as_str()),
        ("target.contract", body.target.contract.as_str()),
        ("target.id", body.target.id.as_str()),
        ("target.boundary", body.target.boundary.as_str()),
        ("preparation.contract", body.preparation.contract.as_str()),
        (
            "authorization.contract",
            body.authorization.contract.as_str(),
        ),
        ("authorization.context", body.authorization.context.as_str()),
        ("limits.id", body.limits.id.as_str()),
        ("limits.version", body.limits.version.as_str()),
    ] {
        transaction_identifier(value, path, &mut diagnostics);
    }
    if body.id == body.intent || body.id == body.attempt || body.intent == body.attempt {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_BODY_INVALID",
            "Transaction, intent, and attempt identities must be distinct.",
            Some("id"),
        ));
    }
    if let Some(projection) = &body.projection {
        transaction_identifier(projection, "projection", &mut diagnostics);
    }
    transaction_exact(
        &body.limits.contract,
        AES_LIMITS_CLAIM,
        "limits.contract",
        &mut diagnostics,
    );
    transaction_exact(
        &body.integrity.contract,
        AES_TRANSACTION_INTEGRITY,
        "integrity.contract",
        &mut diagnostics,
    );
    transaction_exact(
        &body.integrity.digest,
        AES_DIGEST_SHA256,
        "integrity.digest",
        &mut diagnostics,
    );
    for (index, precondition) in body.preconditions.iter().enumerate() {
        transaction_identifier(
            &precondition.contract,
            &format!("preconditions[{index}].contract"),
            &mut diagnostics,
        );
        transaction_identifier(
            &precondition.scope,
            &format!("preconditions[{index}].scope"),
            &mut diagnostics,
        );
        if !is_unsigned_decimal(&precondition.revision) {
            diagnostics.push(transaction_diagnostic(
                "AES_TRANSACTION_BODY_INVALID",
                "Precondition revision must be a canonical unsigned decimal string.",
                Some(&format!("preconditions[{index}].revision")),
            ));
        }
    }
    if !is_unsigned_decimal(&body.assertions.event_count) {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_BODY_INVALID",
            "assertions.eventCount must be a canonical unsigned decimal string.",
            Some("assertions.eventCount"),
        ));
    } else if body.assertions.event_count != body.records.len().to_string() {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_ASSERTION_FAILED",
            "eventCount does not match records length.",
            Some("assertions.eventCount"),
        ));
    }
    for (index, assertion) in body.assertions.containers.iter().enumerate() {
        transaction_identifier(
            &assertion.path,
            &format!("assertions.containers[{index}].path"),
            &mut diagnostics,
        );
        for (field, value) in [
            (
                "payloadDirectItemCount",
                assertion.payload_direct_item_count.as_str(),
            ),
            (
                "resultDirectItemCount",
                assertion.result_direct_item_count.as_str(),
            ),
        ] {
            if !is_unsigned_decimal(value) {
                diagnostics.push(transaction_diagnostic(
                    "AES_TRANSACTION_BODY_INVALID",
                    "Container count must be a canonical unsigned decimal string.",
                    Some(&format!("assertions.containers[{index}].{field}")),
                ));
            }
        }
    }
    for (field, _) in &body.extensions {
        if !is_transaction_extension_field(field) || !registered_fields.contains(&field.as_str()) {
            diagnostics.push(transaction_diagnostic(
                "AES_TRANSACTION_EXTENSION_UNREGISTERED",
                format!("Transaction body field '{field}' is not registered."),
                Some(field),
            ));
        }
    }
    let events = validate_telex_records_with_projection_and_limits(
        &body.records,
        &body.profile,
        body.projection.as_deref(),
        registered_event_fields,
        limits,
    );
    diagnostics.extend(events.diagnostics.into_iter().map(|item| {
        transaction_diagnostic(
            "AES_TRANSACTION_EVENT_INVALID",
            format!("{}: {}", item.code, item.message),
            item.path.as_deref(),
        )
    }));
    if body.application.contract == AES_SCALAR_REPLACEMENT_APPLICATION {
        validate_scalar_transaction(body, &mut diagnostics);
    }
    let logical = transaction_body_value(body);
    if let Err(error) = encode_aes_integrity_value(&logical) {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_BODY_INVALID",
            error.detail,
            None,
        ));
    }
    AesTransactionValidation {
        valid: diagnostics.is_empty(),
        evidence_verified: false,
        diagnostics,
    }
}

pub fn compute_aes_transaction_digest(
    body: &AesTransactionBody,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
) -> Result<AesTransactionDigest, AesTransactionError> {
    compute_aes_transaction_digest_with_limits(
        body,
        registered_fields,
        registered_event_fields,
        &TelexLimits::default(),
    )
}

pub fn compute_aes_transaction_digest_with_limits(
    body: &AesTransactionBody,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    limits: &TelexLimits,
) -> Result<AesTransactionDigest, AesTransactionError> {
    let validation = validate_aes_transaction_body_with_limits(
        body,
        registered_fields,
        registered_event_fields,
        limits,
    );
    if !validation.valid {
        return Err(transaction_error(
            "AES_TRANSACTION_BODY_INVALID",
            "Cannot digest an invalid AES transaction body.",
            validation.diagnostics,
        ));
    }
    let mut bytes = Vec::from(TRANSACTION_DOMAIN);
    encode_integrity_value_into(&transaction_body_value(body), &mut bytes)
        .map_err(|error| transaction_error(error.code, error.detail, Vec::new()))?;
    let digest = Sha256::digest(&bytes);
    Ok(AesTransactionDigest {
        bytes,
        algorithm: AES_DIGEST_SHA256.to_owned(),
        digest: lower_hex(&digest),
    })
}

pub fn verify_aes_transaction_digest(
    body: &AesTransactionBody,
    expected: &str,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
) -> Result<bool, AesTransactionError> {
    verify_aes_transaction_digest_with_limits(
        body,
        expected,
        registered_fields,
        registered_event_fields,
        &TelexLimits::default(),
    )
}

pub fn verify_aes_transaction_digest_with_limits(
    body: &AesTransactionBody,
    expected: &str,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    limits: &TelexLimits,
) -> Result<bool, AesTransactionError> {
    if !is_lower_sha256(expected) {
        return Err(transaction_error(
            "AES_TRANSACTION_INTEGRITY_INVALID",
            "Transaction digest must be 64 lowercase hexadecimal digits.",
            Vec::new(),
        ));
    }
    Ok(compute_aes_transaction_digest_with_limits(
        body,
        registered_fields,
        registered_event_fields,
        limits,
    )?
    .digest
        == expected)
}

pub fn encode_aes_transaction_signature_input(
    digest: &str,
    algorithm: &str,
    key_id: &str,
) -> Result<AesSignatureInput, AesTransactionError> {
    if !is_lower_sha256(digest) || algorithm.is_empty() || key_id.is_empty() {
        return Err(transaction_error(
            "AES_TRANSACTION_SIGNATURE_INVALID",
            "Transaction signature context is invalid.",
            Vec::new(),
        ));
    }
    let context = IntegrityValue::Map(vec![
        integrity_member("signature", AES_TRANSACTION_SIGNATURE),
        integrity_member("integrity", AES_TRANSACTION_INTEGRITY),
        integrity_member("digest", AES_DIGEST_SHA256),
        integrity_member("hash", digest),
        integrity_member("alg", algorithm),
        integrity_member("kid", key_id),
    ]);
    let mut bytes = Vec::from(TRANSACTION_SIGNATURE_DOMAIN);
    encode_integrity_value_into(&context, &mut bytes)
        .map_err(|error| transaction_error(error.code, error.detail, Vec::new()))?;
    Ok(AesSignatureInput { context, bytes })
}

pub fn validate_aes_transaction_envelope(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
) -> AesTransactionValidation {
    validate_aes_transaction_envelope_with_limits(
        envelope,
        require_evidence,
        registered_fields,
        registered_event_fields,
        &TelexLimits::default(),
    )
}

pub fn validate_aes_transaction_envelope_with_limits(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    limits: &TelexLimits,
) -> AesTransactionValidation {
    let mut body = validate_aes_transaction_body_with_limits(
        &envelope.body,
        registered_fields,
        registered_event_fields,
        limits,
    );
    let body_valid = body.valid;
    if envelope.envelope != AES_TRANSACTION_ENVELOPE {
        body.diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_ENVELOPE_INVALID",
            "Transaction envelope identifier is invalid.",
            Some("envelope"),
        ));
    }
    match &envelope.evidence {
        None if require_evidence => body.diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_INTEGRITY_INVALID",
            "Trusted policy requires transaction integrity evidence.",
            Some("evidence"),
        )),
        None => {}
        Some(evidence) => {
            let diagnostic_count = body.diagnostics.len();
            validate_transaction_evidence(evidence, &mut body.diagnostics);
            if body_valid
                && body.diagnostics.len() == diagnostic_count
                && is_lower_sha256(&evidence.hash)
            {
                match verify_aes_transaction_digest_with_limits(
                    &envelope.body,
                    &evidence.hash,
                    registered_fields,
                    registered_event_fields,
                    limits,
                ) {
                    Ok(true) => body.evidence_verified = true,
                    Ok(false) => body.diagnostics.push(transaction_diagnostic(
                        "AES_TRANSACTION_INTEGRITY_MISMATCH",
                        "Transaction integrity digest does not match the body.",
                        Some("evidence.hash"),
                    )),
                    Err(_) => {}
                }
            }
        }
    }
    body.valid = body.diagnostics.is_empty();
    body
}

pub fn inspect_aes_transaction_envelope(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    support: &AesTransactionSupport,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
) -> AesTransactionInspection {
    inspect_aes_transaction_envelope_with_sources_and_limits(
        envelope,
        require_evidence,
        support,
        registered_fields,
        registered_event_fields,
        &[],
        &TelexLimits::default(),
    )
}

#[must_use]
pub fn inspect_aes_transaction_envelope_with_limits(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    support: &AesTransactionSupport,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    limits: &TelexLimits,
) -> AesTransactionInspection {
    inspect_aes_transaction_envelope_with_sources_and_limits(
        envelope,
        require_evidence,
        support,
        registered_fields,
        registered_event_fields,
        &[],
        limits,
    )
}

#[must_use]
pub fn inspect_aes_transaction_envelope_with_sources(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    support: &AesTransactionSupport,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    source_artifacts: &[AesSourceArtifact],
) -> AesTransactionInspection {
    inspect_aes_transaction_envelope_with_sources_and_limits(
        envelope,
        require_evidence,
        support,
        registered_fields,
        registered_event_fields,
        source_artifacts,
        &TelexLimits::default(),
    )
}

#[must_use]
pub fn inspect_aes_transaction_envelope_with_sources_and_limits(
    envelope: &AesTransactionEnvelope,
    require_evidence: bool,
    support: &AesTransactionSupport,
    registered_fields: &[&str],
    registered_event_fields: &[&str],
    source_artifacts: &[AesSourceArtifact],
    limits: &TelexLimits,
) -> AesTransactionInspection {
    let validation = validate_aes_transaction_envelope_with_limits(
        envelope,
        require_evidence,
        registered_fields,
        registered_event_fields,
        limits,
    );
    let mut diagnostics = validation.diagnostics;
    let unsupported = transaction_unsupported(&envelope.body, support);
    let supported = unsupported.is_empty();
    diagnostics.extend(unsupported);
    let provenance = if envelope.body.preparation.contract == AES_SOURCE_BACKED_PREPARATION {
        Some(audit_aes_source_provenance(
            &envelope.body.records,
            source_artifacts,
            true,
            true,
        ))
    } else {
        None
    };
    if let Some(audit) = &provenance {
        diagnostics.extend(audit.diagnostics.iter().map(|item| {
            AesTransactionDiagnostic {
                code: item.code,
                message: item.message.clone(),
                path: item
                    .record
                    .map(|record| format!("records[{record}].{}", item.field.unwrap_or("origin"))),
            }
        }));
    }
    let provenance_verified = provenance
        .as_ref()
        .map(|audit| audit.valid && audit.complete);
    let valid = validation.valid && provenance_verified.unwrap_or(true);
    let ready_for_authorization =
        valid && supported && (!require_evidence || validation.evidence_verified);
    AesTransactionInspection {
        valid,
        supported,
        evidence_verified: validation.evidence_verified,
        provenance_verified,
        ready_for_authorization,
        actionable: false,
        diagnostics,
    }
}

fn transaction_body_value(body: &AesTransactionBody) -> IntegrityValue {
    let mut members = vec![
        integrity_member("transaction", &body.transaction),
        integrity_member("id", &body.id),
        integrity_member("intent", &body.intent),
        integrity_member("attempt", &body.attempt),
        integrity_member("events", &body.events),
        integrity_member("profile", &body.profile),
        (
            "projection".to_owned(),
            body.projection
                .as_ref()
                .map_or(IntegrityValue::Null, |value| {
                    IntegrityValue::String(value.clone())
                }),
        ),
        integrity_member("ordering", &body.ordering),
        (
            "application".to_owned(),
            IntegrityValue::Map(vec![integrity_member(
                "contract",
                &body.application.contract,
            )]),
        ),
        (
            "target".to_owned(),
            IntegrityValue::Map(vec![
                integrity_member("contract", &body.target.contract),
                integrity_member("id", &body.target.id),
                integrity_member("boundary", &body.target.boundary),
            ]),
        ),
        (
            "preconditions".to_owned(),
            IntegrityValue::List(
                body.preconditions
                    .iter()
                    .map(|item| {
                        IntegrityValue::Map(vec![
                            integrity_member("contract", &item.contract),
                            integrity_member("scope", &item.scope),
                            integrity_member("revision", &item.revision),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "preparation".to_owned(),
            IntegrityValue::Map(vec![integrity_member(
                "contract",
                &body.preparation.contract,
            )]),
        ),
        (
            "authorization".to_owned(),
            IntegrityValue::Map(vec![
                integrity_member("contract", &body.authorization.contract),
                integrity_member("context", &body.authorization.context),
            ]),
        ),
        (
            "limits".to_owned(),
            IntegrityValue::Map(vec![
                integrity_member("contract", &body.limits.contract),
                integrity_member("id", &body.limits.id),
                integrity_member("version", &body.limits.version),
            ]),
        ),
        (
            "assertions".to_owned(),
            IntegrityValue::Map(vec![
                integrity_member("eventCount", &body.assertions.event_count),
                (
                    "containers".to_owned(),
                    IntegrityValue::List(
                        body.assertions
                            .containers
                            .iter()
                            .map(|item| {
                                IntegrityValue::Map(vec![
                                    integrity_member("path", &item.path),
                                    integrity_member(
                                        "payloadDirectItemCount",
                                        &item.payload_direct_item_count,
                                    ),
                                    integrity_member(
                                        "resultDirectItemCount",
                                        &item.result_direct_item_count,
                                    ),
                                ])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
        (
            "records".to_owned(),
            IntegrityValue::List(
                body.records
                    .iter()
                    .map(|record| integrity_record_value(record, AES_PROVENANCE_INCLUDED))
                    .collect(),
            ),
        ),
        (
            "integrity".to_owned(),
            IntegrityValue::Map(vec![
                integrity_member("contract", &body.integrity.contract),
                integrity_member("digest", &body.integrity.digest),
            ]),
        ),
    ];
    members.extend(body.extensions.iter().cloned());
    IntegrityValue::Map(members)
}

fn validate_scalar_transaction(
    body: &AesTransactionBody,
    diagnostics: &mut Vec<AesTransactionDiagnostic>,
) {
    if body.profile != PARTIAL_AES_PROFILE || body.projection.is_some() {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement requires aes.partial.v1 body-only event context.",
            Some("profile"),
        ));
    }
    if body.target.contract != AES_ASP_TARGET || body.target.boundary != "$" {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement requires the root-boundary ASP target contract.",
            Some("target"),
        ));
    }
    if body.preconditions.len() != 1
        || body.preconditions[0].contract != AES_ASP_REVISION_PRECONDITION
        || body.preconditions[0].scope != "$"
    {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement requires one root ASP revision precondition.",
            Some("preconditions"),
        ));
    }
    if body.preparation.contract != AES_IDENTITY_PREPARATION
        || body.authorization.contract != AES_HOST_AUTHORIZATION
    {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement requires identity preparation and host authorization context.",
            Some("application"),
        ));
    }
    if body.assertions.event_count != "1"
        || !body.assertions.containers.is_empty()
        || body.records.len() != 1
    {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement carries exactly one record and no container assertions.",
            Some("records"),
        ));
        return;
    }
    let record = &body.records[0];
    let allowed_fields = ["path", "kind", "value"];
    let kind = record.get("kind").unwrap_or_default();
    let scalar_kinds = [
        "StringLiteral",
        "NumberLiteral",
        "InfinityLiteral",
        "NaNLiteral",
        "BooleanLiteral",
        "ToggleLiteral",
        "NullLiteral",
        "HexLiteral",
        "RadixLiteral",
        "EncodingLiteral",
        "SeparatorLiteral",
        "SymbolicLiteral",
        "SansaAddressLiteral",
        "DateLiteral",
        "TimeLiteral",
        "DateTimeLiteral",
        "WTCDateTimeLiteral",
    ];
    if record
        .fields()
        .iter()
        .any(|(field, _)| !allowed_fields.contains(&field.as_str()))
        || record.datatype().is_some()
        || !scalar_kinds.contains(&kind)
        || record.get("value").is_none()
    {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_APPLICATION_INVALID",
            "Scalar replacement record must contain only path, admitted scalar kind, and string value.",
            Some("records[0]"),
        ));
    }
}

fn validate_transaction_evidence(
    evidence: &AesTransactionEvidence,
    diagnostics: &mut Vec<AesTransactionDiagnostic>,
) {
    if evidence.integrity != AES_TRANSACTION_INTEGRITY
        || evidence.digest != AES_DIGEST_SHA256
        || !is_lower_sha256(&evidence.hash)
    {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_INTEGRITY_INVALID",
            "Transaction integrity evidence is invalid.",
            Some("evidence"),
        ));
    }
    for (index, signature) in evidence.signatures.iter().enumerate() {
        if signature.signature != AES_TRANSACTION_SIGNATURE
            || signature.algorithm.is_empty()
            || signature.key_id.is_empty()
            || signature.value.is_empty()
        {
            diagnostics.push(transaction_diagnostic(
                "AES_TRANSACTION_SIGNATURE_INVALID",
                "Transaction signature entry is invalid.",
                Some(&format!("evidence.signatures[{index}]")),
            ));
        }
    }
}

fn transaction_unsupported(
    body: &AesTransactionBody,
    support: &AesTransactionSupport,
) -> Vec<AesTransactionDiagnostic> {
    let mut required = vec![
        (
            "application",
            body.application.contract.as_str(),
            &support.applications,
        ),
        ("target", body.target.contract.as_str(), &support.targets),
        (
            "preparation",
            body.preparation.contract.as_str(),
            &support.preparations,
        ),
        (
            "authorization",
            body.authorization.contract.as_str(),
            &support.authorizations,
        ),
        (
            "integrity",
            body.integrity.contract.as_str(),
            &support.integrity_contracts,
        ),
    ];
    let limit_set = format!("{}@{}", body.limits.id, body.limits.version);
    let mut diagnostics = Vec::new();
    for (component, contract, supported) in required.drain(..) {
        if !supported.iter().any(|candidate| candidate == contract) {
            diagnostics.push(unsupported_transaction(component, contract));
        }
    }
    if !support.limit_sets.contains(&limit_set) {
        diagnostics.push(unsupported_transaction("limits", &limit_set));
    }
    for precondition in &body.preconditions {
        if !support.preconditions.contains(&precondition.contract) {
            diagnostics.push(unsupported_transaction(
                "precondition",
                &precondition.contract,
            ));
        }
    }
    diagnostics
}

fn unsupported_transaction(component: &str, contract: &str) -> AesTransactionDiagnostic {
    transaction_diagnostic(
        "AES_TRANSACTION_UNSUPPORTED_CONTRACT",
        format!("Unsupported {component} contract '{contract}'."),
        Some(component),
    )
}

fn transaction_exact(
    value: &str,
    expected: &str,
    path: &str,
    diagnostics: &mut Vec<AesTransactionDiagnostic>,
) {
    if value != expected {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_BODY_INVALID",
            format!("{path} must be '{expected}'."),
            Some(path),
        ));
    }
}

fn transaction_identifier(
    value: &str,
    path: &str,
    diagnostics: &mut Vec<AesTransactionDiagnostic>,
) {
    if value.is_empty() || value.chars().count() > 256 {
        diagnostics.push(transaction_diagnostic(
            "AES_TRANSACTION_BODY_INVALID",
            format!("{path} must contain 1 to 256 Unicode scalar values."),
            Some(path),
        ));
    }
}

fn is_unsigned_decimal(value: &str) -> bool {
    value == "0"
        || (!value.is_empty()
            && !value.starts_with('0')
            && value.bytes().all(|byte| byte.is_ascii_digit()))
}

fn is_transaction_extension_field(value: &str) -> bool {
    let segments = value.split('.').collect::<Vec<_>>();
    segments.len() >= 3
        && segments[0] == "x"
        && segments[1..].iter().all(|segment| {
            !segment.is_empty()
                && segment.as_bytes()[0].is_ascii_lowercase()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
}

fn transaction_diagnostic(
    code: &'static str,
    message: impl Into<String>,
    path: Option<&str>,
) -> AesTransactionDiagnostic {
    AesTransactionDiagnostic {
        code,
        message: message.into(),
        path: path.map(str::to_owned),
    }
}

fn transaction_error(
    code: &'static str,
    detail: impl Into<String>,
    diagnostics: Vec<AesTransactionDiagnostic>,
) -> AesTransactionError {
    AesTransactionError {
        code,
        detail: detail.into(),
        diagnostics,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTelex {
    pub version: String,
    pub profile: String,
    pub profile_explicit: bool,
    pub projection: Option<String>,
    pub projection_explicit: bool,
    pub records: Vec<TelexRecord>,
    pub canonical: bool,
}

/// Move decoded records and their context without implying semantic validity.
impl From<ParsedTelex> for film::FilmStream {
    fn from(doc: ParsedTelex) -> Self {
        Self {
            profile: doc.profile,
            profile_explicit: doc.profile_explicit,
            projection: doc.projection,
            projection_explicit: doc.projection_explicit,
            records: doc.records,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelexSyntaxError {
    pub code: &'static str,
    pub line: Option<usize>,
    pub detail: String,
    pub counter: Option<&'static str>,
    pub observed: Option<usize>,
    pub limit: Option<usize>,
}

impl TelexSyntaxError {
    fn new(code: &'static str, detail: impl Into<String>, line: Option<usize>) -> Self {
        Self {
            code,
            line,
            detail: detail.into(),
            counter: None,
            observed: None,
            limit: None,
        }
    }

    fn limit(counter: &'static str, observed: usize, limit: usize, line: Option<usize>) -> Self {
        Self {
            code: "TELEX_LIMIT_EXCEEDED",
            line,
            detail: limit_message(counter, observed, limit),
            counter: Some(counter),
            observed: Some(observed),
            limit: Some(limit),
        }
    }
}

impl fmt::Display for TelexSyntaxError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(formatter, "Line {line}: {}", self.detail),
            None => formatter.write_str(&self.detail),
        }
    }
}

impl Error for TelexSyntaxError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelexEncodeError {
    pub code: &'static str,
    pub detail: String,
    pub counter: Option<&'static str>,
    pub observed: Option<usize>,
    pub limit: Option<usize>,
}

impl TelexEncodeError {
    fn new(detail: impl Into<String>) -> Self {
        Self {
            code: "TELEX_ENCODE_ERROR",
            detail: detail.into(),
            counter: None,
            observed: None,
            limit: None,
        }
    }

    fn limit(counter: &'static str, observed: usize, limit: usize) -> Self {
        Self {
            code: "TELEX_LIMIT_EXCEEDED",
            detail: limit_message(counter, observed, limit),
            counter: Some(counter),
            observed: Some(observed),
            limit: Some(limit),
        }
    }
}

impl fmt::Display for TelexEncodeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for TelexEncodeError {}

fn limit_message(counter: &str, observed: usize, limit: usize) -> String {
    format!("{counter} observed value {observed} exceeds configured limit {limit}")
}

fn enforce_syntax_limit(
    counter: &'static str,
    observed: usize,
    limit: usize,
    line: Option<usize>,
) -> Result<(), TelexSyntaxError> {
    if observed > limit {
        return Err(TelexSyntaxError::limit(counter, observed, limit, line));
    }
    Ok(())
}

fn enforce_encode_limit(
    counter: &'static str,
    observed: usize,
    limit: usize,
) -> Result<(), TelexEncodeError> {
    if observed > limit {
        return Err(TelexEncodeError::limit(counter, observed, limit));
    }
    Ok(())
}

fn enforce_physical_limits(input: &str, limits: &TelexLimits) -> Result<(), TelexSyntaxError> {
    enforce_syntax_limit("max_input_bytes", input.len(), limits.max_input_bytes, None)?;
    for (index, raw_line) in input.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        enforce_syntax_limit(
            "max_line_bytes",
            line.len(),
            limits.max_line_bytes,
            Some(index + 1),
        )?;
    }
    Ok(())
}

fn add_encoded_payload_bytes(
    value: &str,
    limits: &TelexLimits,
    current: &mut usize,
) -> Result<(), TelexEncodeError> {
    *current = current.saturating_add(value.len());
    enforce_encode_limit(
        "max_decoded_payload_bytes",
        *current,
        limits.max_decoded_payload_bytes,
    )
}

fn push_wire_line(
    output: &mut String,
    field: &str,
    payload: &str,
    limits: &TelexLimits,
) -> Result<(), TelexEncodeError> {
    let payload_bytes = if payload
        .bytes()
        .any(|byte| byte == b'\\' || byte <= 0x1f || byte == 0x7f)
    {
        payload.chars().fold(0_usize, |size, character| {
            let width = match character {
                '\\' | '\n' | '\r' | '\t' | '\0' => 2,
                character if character <= '\u{001f}' || character == '\u{007f}' => {
                    if u32::from(character) < 16 { 5 } else { 6 }
                }
                character => character.len_utf8(),
            };
            size.saturating_add(width)
        })
    } else {
        payload.len()
    };
    let line_bytes = field.len().saturating_add(1).saturating_add(payload_bytes);
    enforce_encode_limit("max_line_bytes", line_bytes, limits.max_line_bytes)?;
    enforce_encode_limit(
        "max_input_bytes",
        output.len().saturating_add(line_bytes),
        limits.max_input_bytes,
    )?;
    output.push_str(field);
    output.push('=');
    encode_payload_into(payload, output);
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: &'static str,
    pub message: String,
    pub record: Option<usize>,
    pub path: Option<String>,
    pub field: Option<String>,
    pub first_record: Option<usize>,
    pub required_path: Option<String>,
    pub counter: Option<&'static str>,
    pub observed: Option<usize>,
    pub limit: Option<usize>,
}

impl Diagnostic {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            record: None,
            path: None,
            field: None,
            first_record: None,
            required_path: None,
            counter: None,
            observed: None,
            limit: None,
        }
    }

    fn at_record(mut self, record: usize, path: Option<&str>) -> Self {
        self.record = Some(record);
        self.path = path.map(str::to_owned);
        self
    }

    fn with_field(mut self, field: &str) -> Self {
        self.field = Some(field.to_owned());
        self
    }

    fn with_first_record(mut self, record: usize) -> Self {
        self.first_record = Some(record);
        self
    }

    fn with_required_path(mut self, path: &str) -> Self {
        self.required_path = Some(path.to_owned());
        self
    }
}

fn limit_diagnostic(counter: &'static str, observed: usize, limit: usize) -> Diagnostic {
    let mut diagnostic = Diagnostic::new(
        "AES_LIMIT_EXCEEDED",
        limit_message(counter, observed, limit),
    );
    diagnostic.counter = Some(counter);
    diagnostic.observed = Some(observed);
    diagnostic.limit = Some(limit);
    diagnostic
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationResult {
    pub valid: bool,
    pub profile: String,
    pub diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingPath {
    pub field: Option<&'static str>,
    pub path: String,
    pub required_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletenessResult {
    pub complete: bool,
    pub missing: Vec<MissingPath>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelexCompletenessError {
    pub detail: String,
}

impl fmt::Display for TelexCompletenessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl Error for TelexCompletenessError {}

#[derive(Debug)]
pub enum TelexCompletenessCheckError {
    Syntax(TelexSyntaxError),
    Invalid(TelexCompletenessError),
}

impl fmt::Display for TelexCompletenessCheckError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax(error) => error.fmt(formatter),
            Self::Invalid(error) => error.fmt(formatter),
        }
    }
}

impl Error for TelexCompletenessCheckError {}

impl From<TelexSyntaxError> for TelexCompletenessCheckError {
    fn from(error: TelexSyntaxError) -> Self {
        Self::Syntax(error)
    }
}

impl From<TelexCompletenessError> for TelexCompletenessCheckError {
    fn from(error: TelexCompletenessError) -> Self {
        Self::Invalid(error)
    }
}

pub fn check_telex_completeness(
    input: &str,
) -> Result<CompletenessResult, TelexCompletenessCheckError> {
    check_telex_completeness_with_limits(input, &TelexLimits::default())
}

pub fn check_telex_completeness_with_limits(
    input: &str,
    limits: &TelexLimits,
) -> Result<CompletenessResult, TelexCompletenessCheckError> {
    let parsed = parse_telex_with_limits(input, limits)?;
    Ok(check_prefix_completeness(
        &parsed.records,
        parsed.projection.as_deref(),
    )?)
}

pub fn check_prefix_completeness(
    records: &[TelexRecord],
    projection: Option<&str>,
) -> Result<CompletenessResult, TelexCompletenessError> {
    let mut body_paths = HashSet::new();
    let mut header_paths = HashSet::new();

    for (index, record) in records.iter().enumerate() {
        let address_field = record_address_field(record).ok_or_else(|| TelexCompletenessError {
            detail: format!(
                "Telex record {} must have exactly one string address field",
                index + 1
            ),
        })?;
        if address_field == AddressField::Header && projection != Some(AEON_DOCUMENT_PROJECTION) {
            return Err(TelexCompletenessError {
                detail: format!(
                    "Telex record {} requires projection '{AEON_DOCUMENT_PROJECTION}'",
                    index + 1
                ),
            });
        }
        let Some(address) = record.get(address_field.name()) else {
            return Err(TelexCompletenessError {
                detail: format!(
                    "Telex record {} must have exactly one string address field",
                    index + 1
                ),
            });
        };
        match address_field {
            AddressField::Path => {
                body_paths.insert(address);
            }
            AddressField::Header => {
                header_paths.insert(address);
            }
        }
    }

    let mut missing = Vec::new();
    let mut reported = HashSet::new();
    for record in records {
        let Some(address_field) = record_address_field(record) else {
            continue;
        };
        let Some(address) = record.get(address_field.name()) else {
            continue;
        };
        let details = parse_canonical_data_path(address)
            .map_err(|detail| TelexCompletenessError { detail })?;
        let available = match address_field {
            AddressField::Path => &body_paths,
            AddressField::Header => &header_paths,
        };
        for segment in details
            .segments
            .iter()
            .take(details.segments.len().saturating_sub(1))
        {
            let prefix = &address[..segment.prefix_end];
            let report_key = (address_field, prefix.to_owned());
            if available.contains(prefix) || !reported.insert(report_key) {
                continue;
            }
            missing.push(MissingPath {
                field: (address_field == AddressField::Header).then_some("header"),
                path: prefix.to_owned(),
                required_by: address.to_owned(),
            });
        }
    }

    Ok(CompletenessResult {
        complete: missing.is_empty(),
        missing,
    })
}

pub fn parse_telex(input: &str) -> Result<ParsedTelex, TelexSyntaxError> {
    parse_telex_with_limits(input, &TelexLimits::default())
}

pub fn parse_telex_with_limits(
    input: &str,
    limits: &TelexLimits,
) -> Result<ParsedTelex, TelexSyntaxError> {
    parse_version(input, limits, TELEX_VERSION, VERSION_LINE)
}

fn parse_version(
    input: &str,
    limits: &TelexLimits,
    version: &str,
    preamble: &str,
) -> Result<ParsedTelex, TelexSyntaxError> {
    enforce_physical_limits(input, limits)?;
    if input.starts_with('\u{feff}') {
        return Err(TelexSyntaxError::new(
            "TELEX_BOM",
            "UTF-8 byte-order marks are not allowed",
            Some(1),
        ));
    }
    if input
        .as_bytes()
        .iter()
        .enumerate()
        .any(|(index, byte)| *byte == b'\r' && input.as_bytes().get(index + 1) != Some(&b'\n'))
    {
        return Err(TelexSyntaxError::new(
            "TELEX_BARE_CR",
            "Bare carriage returns are not allowed",
            None,
        ));
    }

    let canonical_line_endings = !input.contains("\r\n");
    let normalized = if canonical_line_endings {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(input.replace("\r\n", "\n"))
    };
    let has_final_lf = normalized.ends_with('\n');
    let mut lines: Vec<&str> = normalized.split('\n').collect();
    if has_final_lf {
        lines.pop();
    }

    if lines.first().copied() != Some(preamble) {
        return Err(TelexSyntaxError::new(
            "TELEX_INVALID_PREAMBLE",
            format!("Expected {preamble}"),
            Some(1),
        ));
    }

    if lines.len() == 1 {
        return Ok(ParsedTelex {
            version: version.to_owned(),
            profile: COMPLETE_AES_PROFILE.to_owned(),
            profile_explicit: false,
            projection: None,
            projection_explicit: false,
            records: Vec::new(),
            canonical: canonical_line_endings && has_final_lf,
        });
    }

    let mut profile = COMPLETE_AES_PROFILE.to_owned();
    let mut profile_explicit = false;
    let mut projection = None;
    let mut projection_explicit = false;
    let mut header_canonical = true;
    let mut event_start = 1_usize;
    let mut last_header_rank = None;
    let mut decoded_payload_bytes = 0_usize;
    while let Some(line) = lines.get(event_start).filter(|line| !line.is_empty()) {
        let Some((field, payload)) = line.split_once('=') else {
            break;
        };
        let rank = match field {
            "profile" => 0_usize,
            "projection" => 1_usize,
            _ => break,
        };
        if last_header_rank.is_some_and(|previous| rank < previous) {
            header_canonical = false;
        }
        last_header_rank = Some(rank);
        let line_number = event_start + 1;
        let decoded =
            decode_payload_bounded(payload, line_number, limits, &mut decoded_payload_bytes)?;
        header_canonical &= decoded.canonical;
        if decoded.value.is_empty() {
            let (code, label) = if field == "profile" {
                ("TELEX_EMPTY_PROFILE", "Profile")
            } else {
                ("TELEX_EMPTY_PROJECTION", "Projection")
            };
            return Err(TelexSyntaxError::new(
                code,
                format!("{label} identifier must not be empty"),
                Some(line_number),
            ));
        }
        if field == "profile" {
            if profile_explicit {
                return Err(TelexSyntaxError::new(
                    "TELEX_DUPLICATE_STREAM_FIELD",
                    "Duplicate stream field: profile",
                    Some(line_number),
                ));
            }
            profile = decoded.value;
            profile_explicit = true;
        } else {
            if projection_explicit {
                return Err(TelexSyntaxError::new(
                    "TELEX_DUPLICATE_STREAM_FIELD",
                    "Duplicate stream field: projection",
                    Some(line_number),
                ));
            }
            projection = Some(decoded.value);
            projection_explicit = true;
        }
        event_start += 1;
    }

    if event_start == lines.len() {
        return Ok(ParsedTelex {
            version: version.to_owned(),
            profile,
            profile_explicit,
            projection,
            projection_explicit,
            records: Vec::new(),
            canonical: canonical_line_endings && has_final_lf && header_canonical,
        });
    }

    if lines.get(event_start).copied() != Some("") {
        return Err(TelexSyntaxError::new(
            "TELEX_MISSING_HEADER_SEPARATOR",
            "Expected a blank line after the stream header",
            Some(event_start + 1),
        ));
    }
    event_start += 1;

    let mut records = Vec::new();
    let mut record: Option<Vec<(String, String)>> = None;
    let mut datatype_line = None;
    let mut datatype_component_line = None;
    let mut canonical = canonical_line_endings && has_final_lf && header_canonical;
    let mut separator_width = 1_usize;

    for (index, line) in lines.iter().enumerate().skip(event_start) {
        let line_number = index + 1;
        if line.is_empty() {
            separator_width += 1;
            if let Some(fields) = record.take() {
                enforce_syntax_limit(
                    "max_events",
                    records.len() + 1,
                    limits.max_events,
                    Some(line_number),
                )?;
                let (decoded, descriptor_canonical) =
                    decode_wire_record(fields, datatype_line, datatype_component_line, limits)?;
                canonical &= descriptor_canonical && has_canonical_field_order(&decoded);
                records.push(decoded);
                datatype_line = None;
                datatype_component_line = None;
            }
            continue;
        }

        if separator_width > 1 {
            canonical = false;
        }
        separator_width = 0;
        let fields = record.get_or_insert_with(Vec::new);
        let Some(delimiter) = line.find('=') else {
            return Err(TelexSyntaxError::new(
                "TELEX_INVALID_FIELD_LINE",
                "Expected field=value",
                Some(line_number),
            ));
        };
        if delimiter == 0 {
            return Err(TelexSyntaxError::new(
                "TELEX_INVALID_FIELD_LINE",
                "Expected field=value",
                Some(line_number),
            ));
        }
        let field = &line[..delimiter];
        if !valid_field_name(field) {
            return Err(TelexSyntaxError::new(
                "TELEX_INVALID_FIELD_NAME",
                format!("Invalid field name: {field}"),
                Some(line_number),
            ));
        }
        if fields.iter().any(|(existing, _)| existing == field) {
            return Err(TelexSyntaxError::new(
                "TELEX_DUPLICATE_FIELD",
                format!("Duplicate field: {field}"),
                Some(line_number),
            ));
        }
        enforce_syntax_limit(
            "max_fields_per_event",
            fields.len() + 1,
            limits.max_fields_per_event,
            Some(line_number),
        )?;
        let decoded = decode_payload_bounded(
            &line[delimiter + 1..],
            line_number,
            limits,
            &mut decoded_payload_bytes,
        )?;
        canonical &= decoded.canonical;
        if field == "datatype" {
            datatype_line = Some(line_number);
        } else if (field == "generics" || field == "clarifiers")
            && datatype_component_line.is_none()
        {
            datatype_component_line = Some(line_number);
        }
        fields.push((field.to_owned(), decoded.value));
    }

    if let Some(fields) = record {
        enforce_syntax_limit(
            "max_events",
            records.len() + 1,
            limits.max_events,
            Some(lines.len()),
        )?;
        let (decoded, descriptor_canonical) =
            decode_wire_record(fields, datatype_line, datatype_component_line, limits)?;
        canonical &= descriptor_canonical && has_canonical_field_order(&decoded);
        records.push(decoded);
    }
    if separator_width > 0 {
        canonical = false;
    }
    Ok(ParsedTelex {
        version: version.to_owned(),
        profile,
        profile_explicit,
        projection,
        projection_explicit,
        records,
        canonical,
    })
}

pub fn encode_telex(
    records: &[TelexRecord],
    profile: Option<&str>,
) -> Result<String, TelexEncodeError> {
    encode_telex_with_limits(records, profile, &TelexLimits::default())
}

pub fn encode_telex_with_limits(
    records: &[TelexRecord],
    profile: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_telex_with_projection_and_limits(records, profile, None, limits)
}

pub fn encode_telex_with_projection(
    records: &[TelexRecord],
    profile: Option<&str>,
    projection: Option<&str>,
) -> Result<String, TelexEncodeError> {
    encode_telex_with_projection_and_limits(records, profile, projection, &TelexLimits::default())
}

pub fn encode_telex_with_projection_and_limits(
    records: &[TelexRecord],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_record_views_with_projection_and_limits(records, profile, projection, limits)
}

/// Encode a provisional cutover carrier without semantic AES validation.
/// This is crate-private: callers must validate the exact bytes before release.
pub(crate) fn encode_telex_for_header_staging(
    records: &[TelexRecord],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_record_views_for_staging(records, profile, projection, limits)
}

pub fn encode_aes_event_records_with_projection_and_limits(
    records: &[AesEventRecord],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_record_views_with_projection_and_limits(records, profile, projection, limits)
}

fn encode_record_views_with_projection_and_limits<R: RecordView>(
    records: &[R],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_record_views_impl(records, profile, projection, limits, true, VERSION_LINE)
}

fn encode_record_views_for_staging<R: RecordView>(
    records: &[R],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> Result<String, TelexEncodeError> {
    encode_record_views_impl(records, profile, projection, limits, false, VERSION_LINE)
}

fn encode_limit_error(item: &Diagnostic) -> Option<TelexEncodeError> {
    if item.code != "AES_LIMIT_EXCEEDED" {
        return None;
    }
    Some(TelexEncodeError::limit(
        item.counter?,
        item.observed?,
        item.limit?,
    ))
}

fn encode_record_views_impl<R: RecordView>(
    records: &[R],
    profile: Option<&str>,
    projection: Option<&str>,
    limits: &TelexLimits,
    validate_aes: bool,
    preamble: &str,
) -> Result<String, TelexEncodeError> {
    enforce_encode_limit("max_events", records.len(), limits.max_events)?;
    if profile == Some("") {
        return Err(TelexEncodeError::new(
            "Telex profile must be a non-empty string",
        ));
    }
    if projection == Some("") {
        return Err(TelexEncodeError::new(
            "Telex projection must be a non-empty string",
        ));
    }
    if validate_aes {
        let validation = validate_record_views_for_header_mapping(
            records,
            profile.unwrap_or(COMPLETE_AES_PROFILE),
            projection,
            &[],
            limits,
            header_cutover::HeaderMapping::Revised,
        );
        if let Some(error) = validation.diagnostics.iter().find_map(encode_limit_error) {
            return Err(error);
        }
    }

    let mut encoded =
        String::with_capacity(records.len().saturating_mul(60).min(limits.max_input_bytes));
    encoded.push_str(preamble);
    enforce_encode_limit("max_line_bytes", preamble.len(), limits.max_line_bytes)?;
    let mut decoded_payload_bytes = 0_usize;
    if let Some(profile) = profile {
        add_encoded_payload_bytes(profile, limits, &mut decoded_payload_bytes)?;
        encoded.push('\n');
        push_wire_line(&mut encoded, "profile", profile, limits)?;
    }
    if let Some(projection) = projection {
        add_encoded_payload_bytes(projection, limits, &mut decoded_payload_bytes)?;
        encoded.push('\n');
        push_wire_line(&mut encoded, "projection", projection, limits)?;
    }
    if records.is_empty() {
        encoded.push('\n');
        enforce_encode_limit("max_input_bytes", encoded.len(), limits.max_input_bytes)?;
        return Ok(encoded);
    }

    encoded.push_str("\n\n");
    for (record_index, record) in records.iter().enumerate() {
        if preamble == VERSION_LINE && record.get("kind") == Some("ProseLiteral") {
            return Err(TelexEncodeError::new("Telex 1 cannot encode prose"));
        }
        if record.field_count() == 0 {
            return Err(TelexEncodeError::new(format!(
                "Telex record {} must not be empty",
                record_index + 1
            )));
        }
        enforce_encode_limit(
            "max_fields_per_event",
            record.field_count(),
            limits.max_fields_per_event,
        )?;
        if !R::FIXED_CORE_FIELDS {
            record.validate_encode_field_structure()?;
        }
        if R::FIXED_CORE_FIELDS {
            push_typed_wire_record(record, &mut encoded, limits, &mut decoded_payload_bytes)?;
        } else {
            let mut fields = wire_fields(record, limits).map_err(TelexEncodeError::new)?;
            for (_, value) in &fields {
                add_encoded_payload_bytes(value, limits, &mut decoded_payload_bytes)?;
            }
            if !has_canonical_wire_field_order(&fields) {
                fields.sort_by(|left, right| compare_fields(left.0, right.0));
            }
            for (field_index, (field, value)) in fields.iter().enumerate() {
                if field_index > 0 {
                    encoded.push('\n');
                }
                push_wire_line(&mut encoded, field, value, limits)?;
            }
        }
        if record_index + 1 < records.len() {
            encoded.push_str("\n\n");
        }
    }

    encoded.push('\n');
    enforce_encode_limit("max_input_bytes", encoded.len(), limits.max_input_bytes)?;
    Ok(encoded)
}

fn push_typed_wire_record<R: RecordView>(
    record: &R,
    encoded: &mut String,
    limits: &TelexLimits,
    decoded_payload_bytes: &mut usize,
) -> Result<(), TelexEncodeError> {
    let formatted_datatype = if let Some(descriptor) = record.datatype() {
        validate_datatype_descriptor(descriptor, limits)
            .map_err(|(_, detail)| TelexEncodeError::new(detail))?;
        (!descriptor.generics.is_empty() || !descriptor.clarifiers.is_empty())
            .then(|| format_datatype_descriptor(descriptor))
    } else {
        None
    };
    let datatype = formatted_datatype.as_deref().or_else(|| {
        record
            .datatype()
            .map(|descriptor| descriptor.datatype.as_str())
    });
    let mut field_index = 0_usize;
    for (field, value) in record.fixed_core_fields(datatype) {
        let Some(value) = value else {
            continue;
        };
        add_encoded_payload_bytes(value, limits, decoded_payload_bytes)?;
        if field_index > 0 {
            encoded.push('\n');
        }
        push_wire_line(encoded, field, value, limits)?;
        field_index += 1;
    }
    Ok(())
}

pub fn canonicalize_telex(input: &str) -> Result<String, TelexSyntaxError> {
    canonicalize_telex_with_limits(input, &TelexLimits::default())
}

pub fn canonicalize_telex_with_limits(
    input: &str,
    limits: &TelexLimits,
) -> Result<String, TelexSyntaxError> {
    let parsed = parse_telex_with_limits(input, limits)?;
    let profile = parsed.profile_explicit.then_some(parsed.profile.as_str());
    let projection = parsed
        .projection_explicit
        .then_some(parsed.projection.as_deref())
        .flatten();
    encode_telex_with_projection_and_limits(&parsed.records, profile, projection, limits).map_err(
        |error| TelexSyntaxError {
            code: error.code,
            line: None,
            detail: error.detail,
            counter: error.counter,
            observed: error.observed,
            limit: error.limit,
        },
    )
}

pub fn validate_telex(
    input: &str,
    registered_fields: &[&str],
) -> Result<ValidationResult, TelexSyntaxError> {
    validate_telex_with_limits(input, registered_fields, &TelexLimits::default())
}

pub fn validate_telex_with_limits(
    input: &str,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> Result<ValidationResult, TelexSyntaxError> {
    let parsed = parse_telex_with_limits(input, limits)?;
    let mut accumulator = telex_incremental::SemanticAccumulator::new(
        &parsed.profile,
        parsed.projection.as_deref(),
        registered_fields,
        limits,
    );
    accumulator
        .push_batch(0, parsed.records)
        .expect("fresh accumulator accepts record zero");
    Ok(accumulator.finish().validation)
}

pub fn validate_telex_records(
    records: &[TelexRecord],
    profile: &str,
    registered_fields: &[&str],
) -> ValidationResult {
    validate_telex_records_with_projection_and_limits(
        records,
        profile,
        None,
        registered_fields,
        &TelexLimits::default(),
    )
}

pub fn validate_telex_records_with_projection(
    records: &[TelexRecord],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
) -> ValidationResult {
    validate_telex_records_with_projection_and_limits(
        records,
        profile,
        projection,
        registered_fields,
        &TelexLimits::default(),
    )
}

pub fn validate_telex_records_with_limits(
    records: &[TelexRecord],
    profile: &str,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> ValidationResult {
    validate_telex_records_with_projection_and_limits(
        records,
        profile,
        None,
        registered_fields,
        limits,
    )
}

pub fn validate_telex_records_with_projection_and_limits(
    records: &[TelexRecord],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> ValidationResult {
    validate_record_views_with_projection_and_limits(
        records,
        profile,
        projection,
        registered_fields,
        limits,
    )
}

#[must_use]
pub fn validate_aes_event_records_with_projection_and_limits(
    records: &[AesEventRecord],
    profile: &str,
    projection: Option<&str>,
    limits: &TelexLimits,
) -> ValidationResult {
    validate_record_views_for_header_mapping(
        records,
        profile,
        projection,
        &[],
        limits,
        header_cutover::HeaderMapping::Revised,
    )
}

pub(crate) fn validate_record_views_with_projection_and_limits<R: RecordView>(
    records: &[R],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> ValidationResult {
    validate_record_views_for_header_mapping(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        header_cutover::HeaderMapping::Revised,
    )
}

fn validate_record_views_for_header_mapping<R: RecordView>(
    records: &[R],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
    mapping: header_cutover::HeaderMapping,
) -> ValidationResult {
    validate_selected(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        mapping,
        None,
    )
}

fn validate_selected<R: RecordView>(
    records: &[R],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
    mapping: header_cutover::HeaderMapping,
    nodes: Option<v2::Nodes>,
) -> ValidationResult {
    let mut diagnostics = Vec::new();

    if records.len() > limits.max_events {
        diagnostics.push(limit_diagnostic(
            "max_events",
            records.len(),
            limits.max_events,
        ));
    }

    if profile != COMPLETE_AES_PROFILE && profile != PARTIAL_AES_PROFILE {
        diagnostics.push(Diagnostic::new(
            "AES_UNSUPPORTED_PROFILE",
            format!("Unsupported AES profile: {profile}"),
        ));
    }
    if projection.is_some_and(|value| value != AEON_DOCUMENT_PROJECTION) {
        diagnostics.push(Diagnostic::new(
            "AES_UNSUPPORTED_PROJECTION",
            format!(
                "Unsupported AES projection: {}",
                projection.unwrap_or_default()
            ),
        ));
    }

    let events = prepare_event_candidates(
        records,
        profile,
        projection,
        registered_fields,
        limits,
        &mut diagnostics,
        mapping,
        nodes,
    );
    finalize_event_candidates(
        records,
        &events,
        profile,
        projection,
        limits,
        &mut diagnostics,
        nodes == Some(v2::Nodes::Indexed),
    );

    ValidationResult {
        valid: diagnostics.is_empty(),
        profile: profile.to_owned(),
        diagnostics,
    }
}

/// Experimental shared validator entry point that supplies canonical path
/// evidence from one transient segment arena. The wrapped records and arena
/// are discarded before this function returns.
pub(crate) fn validate_record_views_with_projection_and_limits_path_arena<R: RecordView>(
    records: &[R],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
) -> ValidationResult {
    let mut evidence = Vec::with_capacity(records.len());
    let mut segments = Vec::with_capacity(records.len().saturating_mul(2));
    let mut scratch = Vec::new();
    for record in records {
        let parsed = record_address(record)
            .filter(|path| parse_canonical_data_path_into(path, &mut scratch).is_ok())
            .and_then(|path| {
                let start = u32::try_from(segments.len()).ok()?;
                let len = u32::try_from(scratch.len()).ok()?;
                start.checked_add(len)?;
                segments.extend_from_slice(&scratch);
                Some(PathArenaEvidence {
                    start,
                    len,
                    fingerprint: canonical_path_fingerprint(path),
                })
            })
            .unwrap_or(PathArenaEvidence::ABSENT);
        evidence.push(parsed);
    }
    let arena = PathArena { segments };
    let wrapped = records
        .iter()
        .zip(evidence)
        .map(|(record, evidence)| PathArenaRecord {
            record,
            evidence,
            arena: &arena,
        })
        .collect::<Vec<_>>();
    validate_record_views_with_projection_and_limits(
        &wrapped,
        profile,
        projection,
        registered_fields,
        limits,
    )
}

#[allow(clippy::too_many_arguments)]
fn prepare_event_candidates<R: RecordView>(
    records: &[R],
    profile: &str,
    projection: Option<&str>,
    registered_fields: &[&str],
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
    mapping: header_cutover::HeaderMapping,
    nodes: Option<v2::Nodes>,
) -> Vec<EventCandidate> {
    let registered: HashSet<&str> = registered_fields.iter().copied().collect();
    let mut events = Vec::with_capacity(records.len());
    let mut body_seen = false;
    prepare_event_candidates_into(
        records,
        0,
        profile,
        projection,
        &registered,
        limits,
        &mut body_seen,
        diagnostics,
        &mut events,
        mapping,
        nodes,
    );
    events
}

#[allow(clippy::too_many_arguments)]
fn prepare_event_candidates_into<R: RecordView>(
    records: &[R],
    start_index: usize,
    profile: &str,
    projection: Option<&str>,
    registered: &HashSet<&str>,
    limits: &TelexLimits,
    body_seen: &mut bool,
    diagnostics: &mut Vec<Diagnostic>,
    events: &mut Vec<EventCandidate>,
    mapping: header_cutover::HeaderMapping,
    nodes: Option<v2::Nodes>,
) {
    for (offset, event) in records[start_index..].iter().enumerate() {
        let index = start_index + offset;
        let address_field = record_address_field(event);
        let address = address_field.and_then(|field| event.get(field.name()));
        // Native records retain field order and can contain duplicates even
        // though both physical decoders reject duplicate names.
        let mut names = HashSet::new();
        event.visit_fields(&mut |field, _| {
            if nodes.is_some() && matches!(field, "generics" | "clarifiers") {
                diagnostics.push(
                    Diagnostic::new(
                        "AES_DATATYPE_COMPONENTS",
                        "Datatype components must be structured",
                    )
                    .at_record(index, address)
                    .with_field(field),
                );
            }
            if nodes.is_some() && !names.insert(field) {
                diagnostics.push(
                    Diagnostic::new("AES_INVALID_EVENT", "Duplicate event field")
                        .at_record(index, address)
                        .with_field(field),
                );
            }
            if !CORE_FIELDS.contains(&field) && !registered.contains(field) {
                diagnostics.push(
                    Diagnostic::new(
                        "AES_UNKNOWN_FIELD",
                        format!("Field '{field}' is not registered by profile '{profile}'"),
                    )
                    .at_record(index, address)
                    .with_field(field),
                );
            }
        });
        if let Some(datatype) = event.datatype() {
            match validate_datatype_descriptor(datatype, limits) {
                Ok(()) => {
                    validate_datatype_string_limits(datatype, event, index, limits, diagnostics)
                }
                Err((code, message)) => {
                    diagnostics.push(
                        Diagnostic::new(code, message)
                            .at_record(index, address)
                            .with_field("datatype"),
                    );
                }
            }
        }

        let has_path = event.contains("path");
        let has_header = event.contains("header");
        if !has_path && !has_header {
            diagnostics.push(
                Diagnostic::new(
                    "AES_MISSING_ADDRESS",
                    "AES records require exactly one of 'path' or 'header'",
                )
                .at_record(index, address),
            );
        } else if has_path && has_header {
            diagnostics.push(
                Diagnostic::new(
                    "AES_MULTIPLE_ADDRESSES",
                    "AES records cannot carry both 'path' and 'header'",
                )
                .at_record(index, address),
            );
        }
        if !event.contains("kind") {
            diagnostics.push(
                Diagnostic::new("AES_MISSING_FIELD", "AES records require 'kind'")
                    .at_record(index, address)
                    .with_field("kind"),
            );
        }

        let cached_evidence = event.canonical_path_evidence();
        let cached_details = cached_evidence.map(|evidence| evidence.details);
        let mut cached_path_details = address != Some("$") && cached_evidence.is_some();
        let (mut path_details, path_error) = match address {
            Some("$") => (None, Some("The root is not an event path".to_owned())),
            Some(path) => {
                if cached_evidence.is_some() {
                    (None, None)
                } else if let Some(canonical) = event.canonical_path() {
                    (
                        Some(PathDetailsStorage::Shared {
                            tail: canonical.tail.clone(),
                            depth: canonical.depth,
                            fingerprint: canonical.fingerprint,
                        }),
                        None,
                    )
                } else {
                    match parse_canonical_data_path(path) {
                        Ok(details) => (Some(PathDetailsStorage::Owned(details)), None),
                        Err(message) => (None, Some(message)),
                    }
                }
            }
            None => (None, None),
        };
        if path_error.is_none()
            && let Some(path) = address
        {
            validate_path_limits(
                path,
                cached_details
                    .as_ref()
                    .map(|details| details as &dyn PathDetailsView)
                    .or_else(|| {
                        path_details
                            .as_ref()
                            .map(|details| details as &dyn PathDetailsView)
                    }),
                index,
                address_field,
                nodes.is_some(),
                limits,
                diagnostics,
            );
        }
        if let Some(message) = path_error {
            let field = address_field.map_or("path", AddressField::name);
            let code = if address_field == Some(AddressField::Header) {
                "AES_INVALID_HEADER_PATH"
            } else {
                "AES_INVALID_PATH"
            };
            diagnostics.push(
                Diagnostic::new(code, message)
                    .at_record(index, address)
                    .with_field(field),
            );
            // The root is a parsed address with no member segment. Unlike
            // malformed paths it also fails complete body ancestry. It must
            // never enter the index as a record that could own children.
            if nodes.is_some()
                && profile == COMPLETE_AES_PROFILE
                && address_field == Some(AddressField::Path)
                && address == Some("$")
            {
                diagnostics.push(
                    Diagnostic::new("AES_MISSING_PARENT", "The root has no parent event")
                        .at_record(index, address),
                );
            }
        }
        match address_field {
            Some(AddressField::Header) => {
                if projection != Some(AEON_DOCUMENT_PROJECTION) {
                    diagnostics.push(
                        Diagnostic::new(
                            "AES_HEADER_REQUIRES_PROJECTION",
                            format!(
                                "Header records require projection '{AEON_DOCUMENT_PROJECTION}'"
                            ),
                        )
                        .at_record(index, address)
                        .with_field("header"),
                    );
                }
                if *body_seen {
                    diagnostics.push(
                        Diagnostic::new(
                            "AES_HEADER_ORDER",
                            "Header records must precede body events",
                        )
                        .at_record(index, address)
                        .with_field("header"),
                    );
                }
                let details = cached_details
                    .as_ref()
                    .map(|details| details as &dyn PathDetailsView)
                    .or_else(|| {
                        path_details
                            .as_ref()
                            .map(|details| details as &dyn PathDetailsView)
                    });
                if let (Some(path), Some(details)) = (address, details)
                    && !is_aeon_header_path(path, details, mapping)
                {
                    diagnostics.push(
                        Diagnostic::new(
                            "AES_INVALID_HEADER_PATH",
                            match mapping {
                                header_cutover::HeaderMapping::Legacy => {
                                    "Header paths must begin with a quoted 'aeon:' member"
                                }
                                header_cutover::HeaderMapping::Revised => {
                                    "Header paths must begin with a member"
                                }
                            },
                        )
                        .at_record(index, address)
                        .with_field("header"),
                    );
                    path_details = None;
                    cached_path_details = false;
                }
            }
            Some(AddressField::Path) => *body_seen = true,
            None => {}
        }

        let kind = event.get("kind");
        let indexed = nodes == Some(v2::Nodes::Indexed);
        let known_kind = kind.is_some_and(|kind| {
            VALUE_KINDS.contains(&kind)
                || (nodes.is_some() && kind == "ProseLiteral")
                || (indexed && kind == "NodeHead")
        });
        if let Some(kind) = kind.filter(|_| !known_kind) {
            diagnostics.push(
                Diagnostic::new(
                    "AES_UNKNOWN_KIND",
                    format!("Unknown AES value kind: {kind}"),
                )
                .at_record(index, address)
                .with_field("kind"),
            );
        }
        let reference_target = known_kind
            .then(|| {
                let details = cached_path_details
                    .then_some(cached_details.as_ref())
                    .flatten()
                    .map(|details| details as &dyn PathDetailsView)
                    .or_else(|| {
                        path_details
                            .as_ref()
                            .map(|details| details as &dyn PathDetailsView)
                    });
                // A partial body checks the local selector only for a supplied
                // head value. Complete planes also check structural placement.
                let partial_body =
                    profile == PARTIAL_AES_PROFILE && address_field == Some(AddressField::Path);
                if indexed
                    && kind == Some("NodeHead")
                    && partial_body
                    && event.contains("value")
                    && details.is_some_and(|path| {
                        path.last().map(|segment| segment.kind) != Some(Segment::Index)
                    })
                {
                    diagnostics.push(
                        Diagnostic::new("AES_INVALID_NODE_HEAD", "NodeHead requires an index")
                            .at_record(index, address),
                    );
                }
                let reference =
                    validate_event_value(event, index, nodes.is_some(), limits, diagnostics);
                if indexed && kind == Some("NodeLiteral") {
                    if event.get("tag").is_some() {
                        diagnostics.push(
                            Diagnostic::new(
                                "AES_UNEXPECTED_TAG",
                                "Indexed nodes carry a separate head",
                            )
                            .at_record(index, address),
                        );
                    }
                } else {
                    validate_node_tag(event, index, details, limits, diagnostics);
                }
                reference
            })
            .flatten();
        validate_optional_fields(event, index, diagnostics);
        let path_fingerprint = cached_path_details
            .then(|| cached_evidence.map(|evidence| evidence.fingerprint))
            .flatten()
            .or_else(|| {
                path_details
                    .as_ref()
                    .zip(address)
                    .map(|(details, path)| details.path_fingerprint(path))
            });
        events.push(EventCandidate {
            index,
            address_field,
            path_details,
            cached_path_details,
            path_fingerprint,
            has_valid_reference_target: reference_target.is_some(),
        });
    }
}

fn finalize_event_candidates<R: RecordView>(
    records: &[R],
    events: &[EventCandidate],
    profile: &str,
    projection: Option<&str>,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
    indexed_nodes: bool,
) {
    let body_events = events
        .iter()
        .filter(|candidate| candidate.address_field == Some(AddressField::Path))
        .collect::<Vec<_>>();
    let header_events = events
        .iter()
        .filter(|candidate| candidate.address_field == Some(AddressField::Header))
        .collect::<Vec<_>>();
    let body_index = index_event_paths(records, &body_events);
    let header_index = index_event_paths(records, &header_events);
    validate_represented_structural_limits(records, &body_events, &body_index, limits, diagnostics);
    validate_represented_structural_limits(
        records,
        &header_events,
        &header_index,
        limits,
        diagnostics,
    );
    if profile == COMPLETE_AES_PROFILE {
        validate_complete_stream(
            records,
            &body_events,
            &body_index,
            diagnostics,
            indexed_nodes,
        );
        validate_reference_targets(
            records,
            &body_events,
            (projection == Some(AEON_DOCUMENT_PROJECTION)).then_some(&header_events),
            &body_index.by_path,
            diagnostics,
        );
    }
    if projection == Some(AEON_DOCUMENT_PROJECTION) {
        validate_complete_stream(
            records,
            &header_events,
            &header_index,
            diagnostics,
            indexed_nodes,
        );
        if diagnostics.is_empty() {
            validate_header_order(records, &header_events, diagnostics);
        }
    }
    if profile == COMPLETE_AES_PROFILE {
        validate_identity_uniqueness(
            records,
            &body_events,
            (projection == Some(AEON_DOCUMENT_PROJECTION)).then_some(&header_events),
            diagnostics,
        );
    } else if projection == Some(AEON_DOCUMENT_PROJECTION) {
        validate_identity_uniqueness(records, &header_events, None, diagnostics);
    }
}

fn index_event_paths<'records, 'events, R: RecordView>(
    records: &'records [R],
    events: &[&'events EventCandidate],
) -> EventPathIndex<'records, 'events> {
    let mut by_path =
        PathIndex::with_capacity_and_hasher(events.len(), BuildHasherDefault::default());
    let mut duplicates = Vec::new();
    for &candidate in events {
        if candidate_path_details(records, candidate).is_some()
            && let Some(path) = candidate_address(records, candidate)
            && let Some(fingerprint) = candidate.path_fingerprint
        {
            match by_path.entry(IndexedPath {
                rendered: path,
                fingerprint,
            }) {
                std::collections::hash_map::Entry::Occupied(entry) => {
                    duplicates.push((candidate, *entry.get()));
                }
                std::collections::hash_map::Entry::Vacant(entry) => {
                    entry.insert(candidate);
                }
            }
        }
    }
    EventPathIndex {
        by_path,
        duplicates,
    }
}

fn validate_node_tag<R: RecordView>(
    event: &R,
    index: usize,
    details: Option<&dyn PathDetailsView>,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = record_address(event);
    let kind = event.get("kind").expect("the kind was validated");
    let tag = event.get("tag");
    if kind != "NodeLiteral" {
        if tag.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    "AES_UNEXPECTED_TAG",
                    format!("Kind '{kind}' must not carry 'tag'"),
                )
                .at_record(index, path)
                .with_field("tag"),
            );
        }
        return;
    }
    let Some(tag) = tag else {
        diagnostics.push(
            Diagnostic::new("AES_INVALID_TAG", "Kind 'NodeLiteral' requires 'tag'")
                .at_record(index, path)
                .with_field("tag"),
        );
        return;
    };
    let codepoints = tag.chars().count();
    if codepoints > limits.max_key_segment_codepoints {
        diagnostics.push(
            limit_diagnostic(
                "max_key_segment_codepoints",
                codepoints,
                limits.max_key_segment_codepoints,
            )
            .at_record(index, path)
            .with_field("tag"),
        );
    }
    if let (Some(path), Some(details)) = (path, details)
        && let Some(last) = details.last()
        && last.kind != Segment::Index
    {
        let matches = if tag.is_empty() {
            last.member_codepoints == Some(0)
        } else {
            let terminal = &path[details.parent_prefix_end().unwrap_or(1)..last.prefix_end];
            let key = terminal.trim_start_matches(if last.kind == Segment::Attribute {
                ".@."
            } else {
                "."
            });
            if key.starts_with('[') {
                decode_json_string(key, 1).is_ok_and(|(decoded, _)| decoded == tag)
            } else {
                key == tag
            }
        };
        if !matches {
            diagnostics.push(
                Diagnostic::new(
                    "AES_INVALID_TAG",
                    "A named node's tag must equal the terminal address key",
                )
                .at_record(index, Some(path))
                .with_field("tag"),
            );
        }
    }
}

fn validate_event_value<'a, R: RecordView>(
    event: &'a R,
    index: usize,
    compact_paths: bool,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<&'a str> {
    let kind = event.get("kind")?;
    let path = record_address(event);
    let value = event.get("value");
    if ["ObjectNode", "ListNode", "TupleLiteral", "NodeLiteral"].contains(&kind) {
        if value.is_some() {
            diagnostics.push(
                Diagnostic::new(
                    "AES_UNEXPECTED_VALUE",
                    format!("Kind '{kind}' must not carry 'value'"),
                )
                .at_record(index, path)
                .with_field("value"),
            );
        }
        return None;
    }
    let Some(value) = value else {
        diagnostics.push(
            Diagnostic::new(
                "AES_MISSING_VALUE",
                format!("Kind '{kind}' requires 'value'"),
            )
            .at_record(index, path)
            .with_field("value"),
        );
        return None;
    };

    if matches!(kind, "StringLiteral" | "ProseLiteral")
        && value.chars().count() > limits.max_string_codepoints
    {
        diagnostics.push(
            limit_diagnostic(
                "max_string_codepoints",
                value.chars().count(),
                limits.max_string_codepoints,
            )
            .at_record(index, path)
            .with_field("value"),
        );
    }

    if kind == "NodeHead" && value.chars().count() > limits.max_key_segment_codepoints {
        diagnostics.push(
            limit_diagnostic(
                "max_key_segment_codepoints",
                value.chars().count(),
                limits.max_key_segment_codepoints,
            )
            .at_record(index, path)
            .with_field("value"),
        );
    }
    let exact_valid = match kind {
        "ProseLiteral" => v2::valid_prose(value),
        "InfinityLiteral" => ["Infinity", "-Infinity"].contains(&value),
        "NaNLiteral" => ["NaN", "-NaN"].contains(&value),
        "BooleanLiteral" => ["true", "false"].contains(&value),
        "ToggleLiteral" => ["yes", "no", "on", "off"].contains(&value),
        _ => true,
    };
    if !exact_valid {
        diagnostics.push(
            Diagnostic::new(
                "AES_INVALID_VALUE",
                format!("Invalid '{kind}' payload: {value}"),
            )
            .at_record(index, path)
            .with_field("value"),
        );
    }
    if kind == "HexLiteral"
        && (value.is_empty()
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
    {
        diagnostics.push(
            Diagnostic::new(
                "AES_INVALID_VALUE",
                "Hex payloads require one or more lowercase hexadecimal digits",
            )
            .at_record(index, path)
            .with_field("value"),
        );
    }
    if kind == "SymbolicLiteral" && value.is_empty() {
        diagnostics.push(
            Diagnostic::new("AES_INVALID_VALUE", "Symbol payloads must not be empty")
                .at_record(index, path)
                .with_field("value"),
        );
    }
    if kind == "WTCDateTimeLiteral"
        && let Some((_, reference)) = value.rsplit_once('&')
        && reference.eq_ignore_ascii_case("local")
        && reference != "local"
    {
        diagnostics.push(
            Diagnostic::new(
                "AES_INVALID_VALUE",
                "The reserved WTC reference must be exact lowercase 'local'",
            )
            .at_record(index, path)
            .with_field("value"),
        );
    }
    let mut reference_target = None;
    if ["CloneReference", "PointerReference"].contains(&kind) {
        let parsed = if value == "$" {
            Err(String::from("The root is not an event path"))
        } else {
            parse_canonical_data_path(value)
        };
        if let Err(message) = &parsed {
            diagnostics.push(
                Diagnostic::new("AES_INVALID_REFERENCE", message.clone())
                    .at_record(index, path)
                    .with_field("value"),
            );
        } else {
            validate_path_limits(
                value,
                parsed
                    .as_ref()
                    .ok()
                    .map(|details| details as &dyn PathDetailsView),
                index,
                Some(AddressField::Path),
                compact_paths,
                limits,
                diagnostics,
            );
            reference_target = Some(value);
        }
    }
    reference_target
}

fn validate_optional_fields<R: RecordView>(
    event: &R,
    index: usize,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = record_address(event);
    for field in ["datatype", "identity"] {
        if event.get(field) == Some("") {
            diagnostics.push(
                Diagnostic::new(
                    "AES_EMPTY_FIELD",
                    format!("Field '{field}' must not be empty when present"),
                )
                .at_record(index, path)
                .with_field(field),
            );
        }
    }
    if let Some(origin) = event.get("origin")
        && !valid_origin(origin)
    {
        diagnostics.push(
            Diagnostic::new(
                "AES_INVALID_ORIGIN",
                "Origin must be 'sha256:' followed by 64 lowercase hexadecimal digits",
            )
            .at_record(index, path)
            .with_field("origin"),
        );
    }
    if let Some(span) = event.get("span") {
        if !event.contains("origin") {
            diagnostics.push(
                Diagnostic::new(
                    "AES_SPAN_REQUIRES_ORIGIN",
                    "Field 'span' requires source identity in 'origin'",
                )
                .at_record(index, path)
                .with_field("span"),
            );
        }
        if !valid_span(span) {
            diagnostics.push(
                Diagnostic::new(
                    "AES_INVALID_SPAN",
                    "Span must be canonical 'start-byte:end-byte' with start-byte < end-byte",
                )
                .at_record(index, path)
                .with_field("span"),
            );
        }
    }
}

fn validate_datatype_string_limits<R: RecordView>(
    descriptor: &DatatypeDescriptor,
    event: &R,
    index: usize,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for clarifier in &descriptor.clarifiers {
        let observed = clarifier.value.chars().count();
        if clarifier.kind == ClarifierKind::StringLiteral && observed > limits.max_string_codepoints
        {
            diagnostics.push(
                limit_diagnostic(
                    "max_string_codepoints",
                    observed,
                    limits.max_string_codepoints,
                )
                .at_record(index, record_address(event))
                .with_field("clarifiers"),
            );
        }
    }
    for argument in &descriptor.generics {
        if let GenericArgument::Datatype(nested) = argument {
            validate_datatype_string_limits(nested, event, index, limits, diagnostics);
        }
    }
}

fn validate_path_limits(
    path: &str,
    details: Option<&dyn PathDetailsView>,
    index: usize,
    address_field: Option<AddressField>,
    compact_paths: bool,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let field = address_field.map_or("path", AddressField::name);
    let characters = if path.is_ascii() {
        path.len()
    } else {
        path.chars().count()
    };
    if characters > limits.max_path_characters {
        diagnostics.push(
            limit_diagnostic(
                "max_path_characters",
                characters,
                limits.max_path_characters,
            )
            .at_record(index, Some(path))
            .with_field(field),
        );
    }
    if let Some(details) = details {
        if details.len() > limits.max_path_depth {
            diagnostics.push(
                limit_diagnostic("max_path_depth", details.len(), limits.max_path_depth)
                    .at_record(index, Some(path))
                    .with_field(field),
            );
        }
        let attribute_depth = details.max_attribute_depth();
        if attribute_depth > limits.max_attribute_depth {
            diagnostics.push(
                limit_diagnostic(
                    "max_attribute_depth",
                    attribute_depth,
                    limits.max_attribute_depth,
                )
                .at_record(index, Some(path))
                .with_field(field),
            );
        }
        if details.max_member_codepoints() > limits.max_key_segment_codepoints {
            // Repeating the complete address per failing segment makes
            // rejection quadratic. In v2 retain it on the first occurrence,
            // with record, field and counter evidence on every occurrence.
            let mut diagnostic_path = Some(path);
            details.visit_segments(&mut |segment| {
                if let Some(observed) = segment.member_codepoints
                    && observed > limits.max_key_segment_codepoints
                {
                    diagnostics.push(
                        limit_diagnostic(
                            "max_key_segment_codepoints",
                            observed,
                            limits.max_key_segment_codepoints,
                        )
                        .at_record(index, diagnostic_path)
                        .with_field(field),
                    );
                    if compact_paths {
                        diagnostic_path = None;
                    }
                }
            });
        }
    }
}

fn validate_represented_structural_limits<R: RecordView>(
    records: &[R],
    events: &[&EventCandidate],
    index: &EventPathIndex<'_, '_>,
    limits: &TelexLimits,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let has_duplicates = !index.duplicates.is_empty();
    let mut direct_items: HashMap<
        IndexedPath<'_>,
        usize,
        BuildHasherDefault<PathFingerprintHasher>,
    > = HashMap::with_capacity_and_hasher(events.len(), BuildHasherDefault::default());
    for &candidate in events {
        let Some(path) = candidate_address(records, candidate) else {
            continue;
        };
        let Some(path_fingerprint) = candidate.path_fingerprint else {
            continue;
        };
        let path_key = IndexedPath {
            rendered: path,
            fingerprint: path_fingerprint,
        };
        if candidate_path_details(records, candidate).is_none()
            || has_duplicates
                && !index
                    .by_path
                    .get(&path_key)
                    .is_some_and(|first| std::ptr::eq(*first, candidate))
        {
            continue;
        }
        let Some(details) = candidate_path_details(records, candidate) else {
            continue;
        };
        if matches!(
            records[candidate.index].get("kind"),
            Some("ObjectNode" | "ListNode" | "TupleLiteral" | "NodeLiteral")
        ) {
            let mut depth = 1_usize;
            details.visit_ancestor_prefixes(path, &mut |prefix_end, fingerprint| {
                let prefix = &path[..prefix_end];
                if matches!(
                    index
                        .by_path
                        .get(&IndexedPath {
                            rendered: prefix,
                            fingerprint,
                        })
                        .and_then(|parent| records[parent.index].get("kind")),
                    Some("ObjectNode" | "ListNode" | "TupleLiteral" | "NodeLiteral")
                ) {
                    depth = depth.saturating_add(1);
                }
            });
            if depth > limits.max_value_nesting_depth {
                diagnostics.push(
                    limit_diagnostic(
                        "max_value_nesting_depth",
                        depth,
                        limits.max_value_nesting_depth,
                    )
                    .at_record(candidate.index, candidate_address(records, candidate))
                    .with_field(candidate.address_field.map_or("path", AddressField::name)),
                );
            }
        }
        if details.last().map(|segment| segment.kind) == Some(Segment::Index) && details.len() >= 2
        {
            let parent_prefix_end = details
                .parent_prefix_end()
                .expect("a depth-two path has a parent prefix");
            let parent_path = &path[..parent_prefix_end];
            let parent_fingerprint = details
                .parent_fingerprint(path)
                .expect("a depth-two path has a parent fingerprint");
            *direct_items
                .entry(IndexedPath {
                    rendered: parent_path,
                    fingerprint: parent_fingerprint,
                })
                .or_default() += 1;
        }
    }
    for &parent in events {
        let Some(path) = candidate_address(records, parent) else {
            continue;
        };
        let Some(path_fingerprint) = parent.path_fingerprint else {
            continue;
        };
        let path_key = IndexedPath {
            rendered: path,
            fingerprint: path_fingerprint,
        };
        if candidate_path_details(records, parent).is_none()
            || has_duplicates
                && !index
                    .by_path
                    .get(&path_key)
                    .is_some_and(|first| std::ptr::eq(*first, parent))
        {
            continue;
        }
        let Some(&observed) = direct_items.get(&path_key) else {
            continue;
        };
        let selected = match records[parent.index].get("kind") {
            Some("ListNode") => Some(("max_list_items", limits.max_list_items)),
            Some("TupleLiteral") => Some(("max_tuple_items", limits.max_tuple_items)),
            _ => None,
        };
        if let Some((counter, limit)) = selected
            && observed > limit
        {
            diagnostics.push(
                limit_diagnostic(counter, observed, limit)
                    .at_record(parent.index, Some(path))
                    .with_field(parent.address_field.map_or("path", AddressField::name)),
            );
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct CanonicalPathEvidence<'a> {
    pub(crate) details: PathDetailsSlice<'a>,
    pub(crate) fingerprint: u64,
}

struct PathArena {
    segments: Vec<ParsedSegment>,
}

#[derive(Clone, Copy)]
struct PathArenaEvidence {
    start: u32,
    len: u32,
    fingerprint: u64,
}

impl PathArenaEvidence {
    const ABSENT: Self = Self {
        start: u32::MAX,
        len: 0,
        fingerprint: 0,
    };
}

struct PathArenaRecord<'a, R> {
    record: &'a R,
    evidence: PathArenaEvidence,
    arena: &'a PathArena,
}

impl<R: RecordView> RecordView for PathArenaRecord<'_, R> {
    const FIXED_CORE_FIELDS: bool = R::FIXED_CORE_FIELDS;

    fn field_count(&self) -> usize {
        self.record.field_count()
    }

    fn get(&self, field: &str) -> Option<&str> {
        self.record.get(field)
    }

    fn datatype(&self) -> Option<&DatatypeDescriptor> {
        self.record.datatype()
    }

    fn canonical_path(&self) -> Option<&AesCanonicalPath> {
        self.record.canonical_path()
    }

    fn canonical_path_evidence(&self) -> Option<CanonicalPathEvidence<'_>> {
        if self.evidence.start == u32::MAX {
            return self.record.canonical_path_evidence();
        }
        let start = self.evidence.start as usize;
        let end = start + self.evidence.len as usize;
        Some(CanonicalPathEvidence {
            details: PathDetailsSlice::new(&self.arena.segments[start..end]),
            fingerprint: self.evidence.fingerprint,
        })
    }

    fn visit_fields<'a>(&'a self, visitor: &mut dyn FnMut(&'a str, &'a str)) {
        self.record.visit_fields(visitor);
    }

    fn validate_encode_field_structure(&self) -> Result<(), TelexEncodeError> {
        self.record.validate_encode_field_structure()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PathDetailsSlice<'a>(&'a [ParsedSegment]);

impl<'a> PathDetailsSlice<'a> {
    pub(crate) fn new(segments: &'a [ParsedSegment]) -> Self {
        Self(segments)
    }
}

enum PathDetailsStorage {
    Owned(PathDetails),
    Shared {
        tail: Option<Arc<PathNode>>,
        depth: usize,
        fingerprint: u64,
    },
}

impl PathDetailsStorage {
    fn path_fingerprint(&self, path: &str) -> u64 {
        match self {
            Self::Owned(_) => canonical_path_fingerprint(path),
            Self::Shared { fingerprint, .. } => *fingerprint,
        }
    }

    fn parent_fingerprint(&self, path: &str) -> Option<u64> {
        match self {
            Self::Owned(details) => details
                .parent_prefix_end()
                .map(|prefix_end| canonical_path_fingerprint(&path[..prefix_end])),
            Self::Shared { tail, .. } => tail
                .as_deref()
                .and_then(|node| node.parent.as_deref())
                .map(|node| canonical_path_fingerprint(&path[..node.segment.prefix_end])),
        }
    }

    fn visit_ancestor_prefixes(&self, path: &str, visitor: &mut dyn FnMut(usize, u64)) {
        match self {
            Self::Owned(details) => details.visit_ancestor_prefix_ends(&mut |prefix_end| {
                visitor(prefix_end, canonical_path_fingerprint(&path[..prefix_end]));
            }),
            Self::Shared { tail, .. } => {
                let mut cursor = tail.as_deref().and_then(|node| node.parent.as_deref());
                while let Some(node) = cursor {
                    visitor(
                        node.segment.prefix_end,
                        canonical_path_fingerprint(&path[..node.segment.prefix_end]),
                    );
                    cursor = node.parent.as_deref();
                }
            }
        }
    }
}

impl PathDetailsView for PathDetailsStorage {
    fn len(&self) -> usize {
        match self {
            Self::Owned(details) => details.len(),
            Self::Shared { depth, .. } => *depth,
        }
    }

    fn first(&self) -> Option<ParsedSegment> {
        match self {
            Self::Owned(details) => details.first(),
            Self::Shared { tail, .. } => {
                let mut cursor = tail.as_deref();
                let mut first = None;
                while let Some(node) = cursor {
                    first = Some(node.segment);
                    cursor = node.parent.as_deref();
                }
                first
            }
        }
    }

    fn last(&self) -> Option<ParsedSegment> {
        match self {
            Self::Owned(details) => details.last(),
            Self::Shared { tail, .. } => tail.as_deref().map(|node| node.segment),
        }
    }

    fn parent_prefix_end(&self) -> Option<usize> {
        match self {
            Self::Owned(details) => details.parent_prefix_end(),
            Self::Shared { tail, .. } => tail
                .as_deref()
                .and_then(|node| node.parent.as_deref())
                .map(|parent| parent.segment.prefix_end),
        }
    }

    fn max_attribute_depth(&self) -> usize {
        match self {
            Self::Owned(details) => details.max_attribute_depth(),
            Self::Shared { tail, .. } => tail.as_deref().map_or(0, |node| node.max_attribute_depth),
        }
    }

    fn max_member_codepoints(&self) -> usize {
        match self {
            Self::Owned(details) => details.max_member_codepoints(),
            Self::Shared { tail, .. } => {
                tail.as_deref().map_or(0, |node| node.max_member_codepoints)
            }
        }
    }

    fn visit_segments(&self, visitor: &mut dyn FnMut(ParsedSegment)) {
        match self {
            Self::Owned(details) => details.visit_segments(visitor),
            Self::Shared { tail, .. } => {
                let mut cursor = tail.as_deref();
                while let Some(node) = cursor {
                    visitor(node.segment);
                    cursor = node.parent.as_deref();
                }
            }
        }
    }

    fn visit_ancestor_prefix_ends(&self, visitor: &mut dyn FnMut(usize)) {
        match self {
            Self::Owned(details) => details.visit_ancestor_prefix_ends(visitor),
            Self::Shared { tail, .. } => {
                let mut cursor = tail.as_deref().and_then(|node| node.parent.as_deref());
                while let Some(node) = cursor {
                    visitor(node.segment.prefix_end);
                    cursor = node.parent.as_deref();
                }
            }
        }
    }
}

enum CandidatePathDetails<'a> {
    Prepared(&'a PathDetailsStorage),
    Cached(PathDetailsSlice<'a>),
}

impl CandidatePathDetails<'_> {
    fn parent_fingerprint(&self, path: &str) -> Option<u64> {
        match self {
            Self::Prepared(details) => details.parent_fingerprint(path),
            Self::Cached(details) => details
                .parent_prefix_end()
                .map(|prefix_end| canonical_path_fingerprint(&path[..prefix_end])),
        }
    }

    fn visit_ancestor_prefixes(&self, path: &str, visitor: &mut dyn FnMut(usize, u64)) {
        match self {
            Self::Prepared(details) => details.visit_ancestor_prefixes(path, visitor),
            Self::Cached(details) => {
                details.visit_ancestor_prefix_ends(&mut |prefix_end| {
                    visitor(prefix_end, canonical_path_fingerprint(&path[..prefix_end]));
                });
            }
        }
    }
}

impl PathDetailsView for CandidatePathDetails<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Prepared(details) => details.len(),
            Self::Cached(details) => details.len(),
        }
    }

    fn first(&self) -> Option<ParsedSegment> {
        match self {
            Self::Prepared(details) => details.first(),
            Self::Cached(details) => details.first(),
        }
    }

    fn last(&self) -> Option<ParsedSegment> {
        match self {
            Self::Prepared(details) => details.last(),
            Self::Cached(details) => details.last(),
        }
    }

    fn parent_prefix_end(&self) -> Option<usize> {
        match self {
            Self::Prepared(details) => details.parent_prefix_end(),
            Self::Cached(details) => details.parent_prefix_end(),
        }
    }

    fn max_attribute_depth(&self) -> usize {
        match self {
            Self::Prepared(details) => details.max_attribute_depth(),
            Self::Cached(details) => details.max_attribute_depth(),
        }
    }

    fn max_member_codepoints(&self) -> usize {
        match self {
            Self::Prepared(details) => details.max_member_codepoints(),
            Self::Cached(details) => details.max_member_codepoints(),
        }
    }

    fn visit_segments(&self, visitor: &mut dyn FnMut(ParsedSegment)) {
        match self {
            Self::Prepared(details) => details.visit_segments(visitor),
            Self::Cached(details) => details.visit_segments(visitor),
        }
    }

    fn visit_ancestor_prefix_ends(&self, visitor: &mut dyn FnMut(usize)) {
        match self {
            Self::Prepared(details) => details.visit_ancestor_prefix_ends(visitor),
            Self::Cached(details) => details.visit_ancestor_prefix_ends(visitor),
        }
    }
}

impl PathDetailsView for PathDetailsSlice<'_> {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn first(&self) -> Option<ParsedSegment> {
        self.0.first().copied()
    }

    fn last(&self) -> Option<ParsedSegment> {
        self.0.last().copied()
    }

    fn parent_prefix_end(&self) -> Option<usize> {
        self.0
            .len()
            .checked_sub(2)
            .map(|index| self.0[index].prefix_end)
    }

    fn max_attribute_depth(&self) -> usize {
        let mut maximum = 0_usize;
        let mut current = 0_usize;
        for segment in self.0 {
            current = if segment.kind == Segment::Attribute {
                current.saturating_add(1)
            } else {
                0
            };
            maximum = maximum.max(current);
        }
        maximum
    }

    fn max_member_codepoints(&self) -> usize {
        self.0
            .iter()
            .filter_map(|segment| segment.member_codepoints)
            .max()
            .unwrap_or_default()
    }

    fn visit_segments(&self, visitor: &mut dyn FnMut(ParsedSegment)) {
        for &segment in self.0 {
            visitor(segment);
        }
    }

    fn visit_ancestor_prefix_ends(&self, visitor: &mut dyn FnMut(usize)) {
        for segment in self.0.iter().take(self.0.len().saturating_sub(1)) {
            visitor(segment.prefix_end);
        }
    }
}

struct EventCandidate {
    index: usize,
    address_field: Option<AddressField>,
    path_details: Option<PathDetailsStorage>,
    cached_path_details: bool,
    path_fingerprint: Option<u64>,
    has_valid_reference_target: bool,
}

fn candidate_address<'a, R: RecordView>(
    records: &'a [R],
    candidate: &EventCandidate,
) -> Option<&'a str> {
    candidate
        .address_field
        .and_then(|field| records[candidate.index].get(field.name()))
}

fn candidate_path_details<'a, R: RecordView>(
    records: &'a [R],
    candidate: &'a EventCandidate,
) -> Option<CandidatePathDetails<'a>> {
    candidate
        .path_details
        .as_ref()
        .map(CandidatePathDetails::Prepared)
        .or_else(|| {
            if candidate.cached_path_details {
                records[candidate.index]
                    .canonical_path_evidence()
                    .map(|evidence| CandidatePathDetails::Cached(evidence.details))
            } else {
                None
            }
        })
}

// Keep the open ancestry as borrowed paths, including for arena-backed records.
fn validate_header_order<R: RecordView>(
    records: &[R],
    events: &[&EventCandidate],
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut open: Vec<(&str, Segment)> = Vec::new();
    for candidate in events {
        let Some(details) = candidate_path_details(records, candidate) else {
            continue;
        };
        let Some(path) = candidate_address(records, candidate) else {
            continue;
        };
        let Some(last) = details.last() else { continue };
        let level = details.len() - 1;
        if let Some(end) = details.parent_prefix_end() {
            let parent = &path[..end];
            let sibling_out_of_order = match (open.get(level), last.kind) {
                (Some((_, prior)), Segment::Attribute) => *prior != Segment::Attribute,
                // Equal parent and canonical decimal indexes allow exact comparison
                // without converting an arbitrarily large index to a machine integer.
                (Some((prior, Segment::Index)), Segment::Index) => {
                    (prior.len(), *prior) > (path.len(), path)
                }
                _ => false,
            };
            if open.get(level - 1).map(|entry| entry.0) != Some(parent) || sibling_out_of_order {
                diagnostics.push(
                    Diagnostic::new(
                        "AES_HEADER_ORDER",
                        "Header records must follow depth-first preorder",
                    )
                    .at_record(candidate.index, Some(path))
                    .with_field("header"),
                );
                return;
            }
        }
        open.truncate(level);
        open.push((path, last.kind));
    }
}

fn validate_complete_stream<R: RecordView>(
    records: &[R],
    events: &[&EventCandidate],
    index: &EventPathIndex<'_, '_>,
    diagnostics: &mut Vec<Diagnostic>,
    indexed_nodes: bool,
) {
    for &(candidate, first) in &index.duplicates {
        let path = candidate_address(records, candidate)
            .expect("an indexed duplicate candidate has an address");
        diagnostics.push(
            Diagnostic::new(
                "AES_DUPLICATE_PATH",
                format!("Duplicate event path '{path}'"),
            )
            .at_record(candidate.index, Some(path))
            .with_first_record(first.index),
        );
    }

    for candidate in events {
        let Some(details) = candidate_path_details(records, candidate) else {
            continue;
        };
        let path = candidate_address(records, candidate);
        let head = indexed_nodes && records[candidate.index].get("kind") == Some("NodeHead");
        if details.len() == 1 {
            if head {
                diagnostics.push(
                    Diagnostic::new("AES_INVALID_NODE_HEAD", "A head requires a node parent")
                        .at_record(candidate.index, path),
                );
            }
            if details.first().map(|segment| segment.kind) != Some(Segment::Member) {
                diagnostics.push(
                    Diagnostic::new(
                        "AES_MISSING_PARENT",
                        "Only a member event can be a direct child of the unrepresented '$' root",
                    )
                    .at_record(candidate.index, path)
                    .with_required_path("$"),
                );
            }
            continue;
        }

        let Some(segment) = details.last().map(|segment| segment.kind) else {
            continue;
        };
        let Some(path) = path else {
            continue;
        };
        let parent_path = &path[..details
            .parent_prefix_end()
            .expect("a non-root child has a parent prefix")];
        let parent_fingerprint = details
            .parent_fingerprint(path)
            .expect("a non-root child has a parent fingerprint");
        let Some(parent) = index.by_path.get(&IndexedPath {
            rendered: parent_path,
            fingerprint: parent_fingerprint,
        }) else {
            diagnostics.push(
                Diagnostic::new(
                    "AES_MISSING_PARENT",
                    format!("Missing parent event '{parent_path}'"),
                )
                .at_record(candidate.index, Some(path))
                .with_required_path(parent_path),
            );
            continue;
        };
        let parent_kind = records[parent.index].get("kind");
        // Complete planes resolve the parent before testing head placement.
        if indexed_nodes
            && (segment == Segment::Index && parent_kind == Some("NodeLiteral")) != head
        {
            diagnostics.push(
                Diagnostic::new(
                    "AES_INVALID_NODE_HEAD",
                    "Only NodeHead can be indexed directly under a node",
                )
                .at_record(candidate.index, Some(path)),
            );
            continue;
        }
        match segment {
            Segment::Member if parent_kind != Some("ObjectNode") => diagnostics.push(
                incompatible_parent(records, candidate, parent_path, parent_kind, "ObjectNode"),
            ),
            Segment::Index
                if ![
                    Some("ListNode"),
                    Some("TupleLiteral"),
                    Some("NodeLiteral"),
                    Some("NodeHead"),
                ]
                .contains(&parent_kind) =>
            {
                diagnostics.push(incompatible_parent(
                    records,
                    candidate,
                    parent_path,
                    parent_kind,
                    "ListNode, TupleLiteral, or NodeLiteral",
                ));
            }
            Segment::Attribute | Segment::Member | Segment::Index => {}
        }
    }
}

fn validate_reference_targets<R: RecordView>(
    records: &[R],
    reference_events: &[&EventCandidate],
    additional_reference_events: Option<&[&EventCandidate]>,
    body_by_path: &PathIndex<'_, '_>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    if !reference_events
        .iter()
        .chain(
            additional_reference_events
                .into_iter()
                .flat_map(|events| events.iter()),
        )
        .any(|candidate| candidate.has_valid_reference_target)
    {
        return;
    }

    for candidate in reference_events.iter().chain(
        additional_reference_events
            .into_iter()
            .flat_map(|events| events.iter()),
    ) {
        if !candidate.has_valid_reference_target {
            continue;
        }
        let target = records[candidate.index]
            .get("value")
            .expect("a prepared reference target retains its value");
        if !body_by_path.contains_key(&IndexedPath {
            rendered: target,
            fingerprint: canonical_path_fingerprint(target),
        }) {
            diagnostics.push(
                Diagnostic::new(
                    "AES_MISSING_REFERENCE_TARGET",
                    format!("Missing reference target '{target}'"),
                )
                .at_record(candidate.index, candidate_address(records, candidate))
                .with_field("value")
                .with_required_path(target),
            );
        }
    }
}

fn validate_identity_uniqueness<R: RecordView>(
    records: &[R],
    events: &[&EventCandidate],
    additional_events: Option<&[&EventCandidate]>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut identities: HashMap<&str, usize> = HashMap::new();
    for candidate in events.iter().chain(
        additional_events
            .into_iter()
            .flat_map(|events| events.iter()),
    ) {
        let Some(identity) = records[candidate.index]
            .get("identity")
            .filter(|value| !value.is_empty())
        else {
            continue;
        };
        if let Some(first) = identities.get(identity) {
            diagnostics.push(
                Diagnostic::new(
                    "AES_DUPLICATE_IDENTITY",
                    format!("Duplicate structural identity '{identity}'"),
                )
                .at_record(candidate.index, candidate_address(records, candidate))
                .with_field("identity")
                .with_first_record(*first),
            );
        } else {
            identities.insert(identity, candidate.index);
        }
    }
}

fn incompatible_parent<R: RecordView>(
    records: &[R],
    candidate: &EventCandidate,
    parent_path: &str,
    actual: Option<&str>,
    expected: &str,
) -> Diagnostic {
    Diagnostic::new(
        "AES_INCOMPATIBLE_PARENT",
        format!(
            "Parent '{parent_path}' has kind '{}'; expected {expected}",
            actual.unwrap_or("")
        ),
    )
    .at_record(candidate.index, candidate_address(records, candidate))
    .with_required_path(parent_path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AddressField {
    Path,
    Header,
}

impl AddressField {
    const fn name(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Header => "header",
        }
    }
}

fn record_address_field<R: RecordView>(record: &R) -> Option<AddressField> {
    match (record.contains("path"), record.contains("header")) {
        (true, false) => Some(AddressField::Path),
        (false, true) => Some(AddressField::Header),
        _ => None,
    }
}

fn record_address<R: RecordView>(record: &R) -> Option<&str> {
    record_address_field(record).and_then(|field| record.get(field.name()))
}

fn is_aeon_header_path(
    path: &str,
    details: &dyn PathDetailsView,
    mapping: header_cutover::HeaderMapping,
) -> bool {
    let Some(first_member) = details
        .first()
        .filter(|segment| segment.kind == Segment::Member)
    else {
        return false;
    };
    if mapping == header_cutover::HeaderMapping::Revised {
        return true;
    }
    let first = &path[..first_member.prefix_end];
    if !first.starts_with("$.[") {
        return false;
    }
    decode_json_string(first, 3)
        .is_ok_and(|(member, _)| member.starts_with("aeon:") && member.len() > 5)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Segment {
    Member,
    Index,
    Attribute,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PathDetails {
    segments: Vec<ParsedSegment>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PathNode {
    parent: Option<Arc<PathNode>>,
    segment: ParsedSegment,
    max_attribute_depth: usize,
    current_attribute_depth: usize,
    max_member_codepoints: usize,
}

impl PathNode {
    fn new(parent: Option<Arc<Self>>, segment: ParsedSegment) -> Self {
        let current_attribute_depth = if segment.kind == Segment::Attribute {
            parent
                .as_deref()
                .map_or(1, |node| node.current_attribute_depth.saturating_add(1))
        } else {
            0
        };
        let max_attribute_depth = parent.as_deref().map_or(current_attribute_depth, |node| {
            node.max_attribute_depth.max(current_attribute_depth)
        });
        let max_member_codepoints = parent.as_deref().map_or_else(
            || segment.member_codepoints.unwrap_or_default(),
            |node| {
                node.max_member_codepoints
                    .max(segment.member_codepoints.unwrap_or_default())
            },
        );
        Self {
            parent,
            segment,
            max_attribute_depth,
            current_attribute_depth,
            max_member_codepoints,
        }
    }
}

const CANONICAL_PATH_FINGERPRINT_PRIME: u64 = 0x0000_0100_0000_01b3;
static CANONICAL_PATH_FINGERPRINT_OFFSET: OnceLock<u64> = OnceLock::new();

fn canonical_path_fingerprint_offset() -> u64 {
    *CANONICAL_PATH_FINGERPRINT_OFFSET
        .get_or_init(|| RandomState::new().hash_one(b"aes.canonical-path-fingerprint.v1"))
}

fn canonical_path_fingerprint(path: &str) -> u64 {
    extend_canonical_path_fingerprint(canonical_path_fingerprint_offset(), path.as_bytes())
}

fn extend_canonical_path_fingerprint(mut fingerprint: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        fingerprint ^= u64::from(byte);
        fingerprint = fingerprint.wrapping_mul(CANONICAL_PATH_FINGERPRINT_PRIME);
    }
    fingerprint
}

#[derive(Clone, Copy)]
struct IndexedPath<'a> {
    rendered: &'a str,
    fingerprint: u64,
}

impl PartialEq for IndexedPath<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.rendered == other.rendered
    }
}

impl Eq for IndexedPath<'_> {}

impl Hash for IndexedPath<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.fingerprint);
    }
}

/// The path fingerprint is already process-seeded and incrementally computed.
/// Feeding it through `RandomState` again only repeats keyed hashing on every
/// validation lookup. This hasher preserves the cached value as the table hash;
/// `IndexedPath::eq` still compares complete rendered paths, so collisions do
/// not affect identity or validation semantics.
#[derive(Default)]
struct PathFingerprintHasher(u64);

impl Hasher for PathFingerprintHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0 = extend_canonical_path_fingerprint(canonical_path_fingerprint_offset(), bytes);
    }

    fn write_u64(&mut self, fingerprint: u64) {
        self.0 = fingerprint;
    }
}

type PathIndex<'path, 'event> =
    HashMap<IndexedPath<'path>, &'event EventCandidate, BuildHasherDefault<PathFingerprintHasher>>;

struct EventPathIndex<'path, 'event> {
    by_path: PathIndex<'path, 'event>,
    duplicates: Vec<(&'event EventCandidate, &'event EventCandidate)>,
}

#[cfg(test)]
mod path_fingerprint_tests {
    use super::{
        AesCanonicalPath, BuildHasherDefault, HashMap, IndexedPath, PathFingerprintHasher,
    };

    #[test]
    fn reserved_root_builds_the_same_canonical_path() {
        let mut reserved = AesCanonicalPath::root_with_capacity(32);
        reserved.push_member("items").expect("member");
        reserved.push_index(12);
        reserved.push_attribute("metadata").expect("attribute");

        let parsed = AesCanonicalPath::parse("$.items[12].@.metadata".to_owned()).expect("path");
        assert_eq!(reserved, parsed);
    }

    #[test]
    fn indexed_paths_keep_rendered_equality_when_fingerprints_collide() {
        let mut paths: HashMap<IndexedPath<'_>, usize, BuildHasherDefault<PathFingerprintHasher>> =
            HashMap::default();
        let first = IndexedPath {
            rendered: "$.first",
            fingerprint: 7,
        };
        let second = IndexedPath {
            rendered: "$.second",
            fingerprint: 7,
        };

        paths.insert(first, 1);
        paths.insert(second, 2);

        assert_eq!(paths.len(), 2);
        assert_eq!(paths.get(&first), Some(&1));
        assert_eq!(paths.get(&second), Some(&2));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParsedSegment {
    kind: Segment,
    prefix_end: usize,
    member_codepoints: Option<usize>,
}

trait PathDetailsView {
    fn len(&self) -> usize;
    fn first(&self) -> Option<ParsedSegment>;
    fn last(&self) -> Option<ParsedSegment>;
    fn parent_prefix_end(&self) -> Option<usize>;
    fn max_attribute_depth(&self) -> usize;
    fn max_member_codepoints(&self) -> usize;
    fn visit_segments(&self, visitor: &mut dyn FnMut(ParsedSegment));
    fn visit_ancestor_prefix_ends(&self, visitor: &mut dyn FnMut(usize));
}

impl PathDetailsView for PathDetails {
    fn len(&self) -> usize {
        self.segments.len()
    }

    fn first(&self) -> Option<ParsedSegment> {
        self.segments.first().copied()
    }

    fn last(&self) -> Option<ParsedSegment> {
        self.segments.last().copied()
    }

    fn parent_prefix_end(&self) -> Option<usize> {
        self.segments
            .len()
            .checked_sub(2)
            .map(|index| self.segments[index].prefix_end)
    }

    fn max_attribute_depth(&self) -> usize {
        let mut maximum = 0_usize;
        let mut current = 0_usize;
        for segment in &self.segments {
            current = if segment.kind == Segment::Attribute {
                current.saturating_add(1)
            } else {
                0
            };
            maximum = maximum.max(current);
        }
        maximum
    }

    fn max_member_codepoints(&self) -> usize {
        self.segments
            .iter()
            .filter_map(|segment| segment.member_codepoints)
            .max()
            .unwrap_or_default()
    }

    fn visit_segments(&self, visitor: &mut dyn FnMut(ParsedSegment)) {
        for &segment in &self.segments {
            visitor(segment);
        }
    }

    fn visit_ancestor_prefix_ends(&self, visitor: &mut dyn FnMut(usize)) {
        for segment in self
            .segments
            .iter()
            .take(self.segments.len().saturating_sub(1))
        {
            visitor(segment.prefix_end);
        }
    }
}

fn parse_canonical_data_path(path: &str) -> Result<PathDetails, String> {
    let mut segments = Vec::new();
    parse_canonical_data_path_into(path, &mut segments)?;
    Ok(PathDetails { segments })
}

pub(crate) fn parse_canonical_data_path_into(
    path: &str,
    segments: &mut Vec<ParsedSegment>,
) -> Result<(), String> {
    segments.clear();
    if !path.starts_with('$') {
        return Err(format!("Expected an absolute canonical path: {path}"));
    }
    if path == "$" {
        return Ok(());
    }

    let bytes = path.as_bytes();
    let mut cursor = 1_usize;
    while cursor < bytes.len() {
        let (segment, codepoints) = if path[cursor..].starts_with(".@.") {
            cursor += 3;
            let parsed = read_member(path, cursor)?;
            cursor = parsed.0;
            (Segment::Attribute, Some(parsed.1))
        } else if bytes[cursor] == b'.' {
            cursor += 1;
            let parsed = read_member(path, cursor)?;
            cursor = parsed.0;
            (Segment::Member, Some(parsed.1))
        } else if bytes[cursor] == b'[' {
            cursor = read_index_end(path, cursor)?;
            (Segment::Index, None)
        } else {
            return Err(format!("Invalid canonical path segment in: {path}"));
        };
        segments.push(ParsedSegment {
            kind: segment,
            prefix_end: cursor,
            member_codepoints: codepoints,
        });
    }
    Ok(())
}

fn read_member(path: &str, cursor: usize) -> Result<(usize, usize), String> {
    let bytes = path.as_bytes();
    if bytes.get(cursor) == Some(&b'[') {
        if bytes.get(cursor + 1) != Some(&b'"') {
            return Err(format!(
                "Expected a quoted canonical member in path: {path}"
            ));
        }
        let (decoded, quote_end) = decode_json_string(path, cursor + 1)?;
        if bytes.get(quote_end + 1) != Some(&b']') {
            return Err(format!(
                "Unterminated quoted canonical member in path: {path}"
            ));
        }
        let encoded = &path[cursor + 1..=quote_end];
        if valid_bare_member(&decoded) || canonical_json_string(&decoded) != encoded {
            return Err(format!("Non-canonical quoted member in path: {path}"));
        }
        return Ok((quote_end + 2, decoded.chars().count()));
    }

    let Some(first) = bytes.get(cursor).copied() else {
        return Err(format!("Invalid canonical member in path: {path}"));
    };
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return Err(format!("Invalid canonical member in path: {path}"));
    }
    let mut end = cursor + 1;
    while bytes
        .get(end)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
    {
        end += 1;
    }
    Ok((end, end - cursor))
}

fn valid_bare_member(member: &str) -> bool {
    let mut bytes = member.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn read_index_end(path: &str, cursor: usize) -> Result<usize, String> {
    let bytes = path.as_bytes();
    let mut end = cursor + 1;
    let digit_start = end;
    while bytes.get(end).is_some_and(u8::is_ascii_digit) {
        end += 1;
    }
    let digits = &path[digit_start..end];
    if digits.is_empty()
        || (digits.len() > 1 && digits.starts_with('0'))
        || bytes.get(end) != Some(&b']')
    {
        return Err(format!("Invalid canonical index in path: {path}"));
    }
    Ok(end + 1)
}

fn decode_json_string(input: &str, quote_start: usize) -> Result<(String, usize), String> {
    let bytes = input.as_bytes();
    let mut cursor = quote_start + 1;
    let mut decoded = String::new();
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'"' => return Ok((decoded, cursor)),
            b'\\' => {
                cursor += 1;
                let Some(escape) = bytes.get(cursor).copied() else {
                    break;
                };
                match escape {
                    b'"' => decoded.push('"'),
                    b'\\' => decoded.push('\\'),
                    b'/' => decoded.push('/'),
                    b'b' => decoded.push('\u{0008}'),
                    b'f' => decoded.push('\u{000c}'),
                    b'n' => decoded.push('\n'),
                    b'r' => decoded.push('\r'),
                    b't' => decoded.push('\t'),
                    b'u' => {
                        let (scalar, next) = decode_json_unicode_escape(input, cursor + 1)?;
                        decoded.push(scalar);
                        cursor = next - 1;
                    }
                    _ => return Err(format!("Invalid quoted canonical member in path: {input}")),
                }
                cursor += 1;
            }
            byte if byte < 0x20 => {
                return Err(format!("Invalid quoted canonical member in path: {input}"));
            }
            _ => {
                let Some(character) = input[cursor..].chars().next() else {
                    break;
                };
                decoded.push(character);
                cursor += character.len_utf8();
            }
        }
    }
    Err(format!(
        "Unterminated quoted canonical member in path: {input}"
    ))
}

fn decode_json_unicode_escape(input: &str, digits_start: usize) -> Result<(char, usize), String> {
    let first_end = digits_start + 4;
    let Some(first_digits) = input.get(digits_start..first_end) else {
        return Err(format!("Invalid quoted canonical member in path: {input}"));
    };
    let first = u16::from_str_radix(first_digits, 16)
        .map_err(|_| format!("Invalid quoted canonical member in path: {input}"))?;
    if (0xd800..=0xdbff).contains(&first) {
        let second_prefix_end = first_end + 2;
        if input.get(first_end..second_prefix_end) != Some("\\u") {
            return Err(format!("Invalid quoted canonical member in path: {input}"));
        }
        let second_end = second_prefix_end + 4;
        let Some(second_digits) = input.get(second_prefix_end..second_end) else {
            return Err(format!("Invalid quoted canonical member in path: {input}"));
        };
        let second = u16::from_str_radix(second_digits, 16)
            .map_err(|_| format!("Invalid quoted canonical member in path: {input}"))?;
        if !(0xdc00..=0xdfff).contains(&second) {
            return Err(format!("Invalid quoted canonical member in path: {input}"));
        }
        let scalar = 0x1_0000 + ((u32::from(first) - 0xd800) << 10) + (u32::from(second) - 0xdc00);
        let character = char::from_u32(scalar)
            .ok_or_else(|| format!("Invalid quoted canonical member in path: {input}"))?;
        return Ok((character, second_end));
    }
    if (0xdc00..=0xdfff).contains(&first) {
        return Err(format!("Invalid quoted canonical member in path: {input}"));
    }
    let character = char::from_u32(u32::from(first))
        .ok_or_else(|| format!("Invalid quoted canonical member in path: {input}"))?;
    Ok((character, first_end))
}

fn canonical_json_string(value: &str) -> String {
    let mut encoded = String::from("\"");
    for character in value.chars() {
        match character {
            '"' => encoded.push_str("\\\""),
            '\\' => encoded.push_str("\\\\"),
            '\u{0008}' => encoded.push_str("\\b"),
            '\u{000c}' => encoded.push_str("\\f"),
            '\n' => encoded.push_str("\\n"),
            '\r' => encoded.push_str("\\r"),
            '\t' => encoded.push_str("\\t"),
            character if character <= '\u{001f}' => {
                encoded.push_str(&format!("\\u{:04x}", u32::from(character)));
            }
            character => encoded.push(character),
        }
    }
    encoded.push('"');
    encoded
}

fn decode_wire_record(
    mut fields: Vec<(String, String)>,
    datatype_line: Option<usize>,
    datatype_component_line: Option<usize>,
    limits: &TelexLimits,
) -> Result<(TelexRecord, bool), TelexSyntaxError> {
    if let Some((field, _)) = fields
        .iter()
        .find(|(field, _)| field == "generics" || field == "clarifiers")
    {
        return Err(TelexSyntaxError::new(
            "TELEX_INVALID_DATATYPE",
            format!("Logical AES field '{field}' must be encoded through the Telex datatype line"),
            datatype_component_line,
        ));
    }
    let Some(index) = fields.iter().position(|(field, _)| field == "datatype") else {
        return Ok((
            TelexRecord {
                fields,
                datatype: None,
            },
            true,
        ));
    };
    let encoded = fields[index].1.clone();
    let descriptor = parse_datatype_descriptor(&encoded, limits).map_err(|detail| {
        let code = if detail.contains("exceeds configured limit") {
            "TELEX_DATATYPE_LIMIT"
        } else {
            "TELEX_INVALID_DATATYPE"
        };
        TelexSyntaxError::new(code, detail, datatype_line)
    })?;
    let canonical = format_datatype_descriptor(&descriptor) == encoded;
    fields[index].1.clone_from(&descriptor.datatype);
    Ok((
        TelexRecord {
            fields,
            datatype: Some(descriptor),
        },
        canonical,
    ))
}

fn wire_fields<'a, R: RecordView>(
    record: &'a R,
    limits: &TelexLimits,
) -> Result<Vec<(&'a str, Cow<'a, str>)>, String> {
    let mut wire_datatype = if let Some(descriptor) = record.datatype() {
        validate_datatype_descriptor(descriptor, limits).map_err(|(_, detail)| detail)?;
        Some(
            if descriptor.generics.is_empty() && descriptor.clarifiers.is_empty() {
                Cow::Borrowed(descriptor.datatype.as_str())
            } else {
                Cow::Owned(format_datatype_descriptor(descriptor))
            },
        )
    } else {
        None
    };
    let mut fields = Vec::with_capacity(record.field_count());
    record.visit_fields(&mut |field, value| {
        if field == "datatype" {
            let Some(datatype) = wire_datatype.take() else {
                fields.push((field, Cow::Borrowed(value)));
                return;
            };
            fields.push((field, datatype));
        } else {
            fields.push((field, Cow::Borrowed(value)));
        }
    });
    if wire_datatype.is_some() {
        return Err("A structured datatype requires the logical datatype field".to_owned());
    }
    Ok(fields)
}

/// Parse the logical datatype field into its encoding-neutral components.
pub fn parse_datatype_descriptor(
    input: &str,
    limits: &TelexLimits,
) -> Result<DatatypeDescriptor, String> {
    let mut parser = DatatypeParser {
        input,
        cursor: 0,
        items: 0,
        limits: *limits,
    };
    let descriptor = parser.parse_descriptor(0)?;
    parser.skip_whitespace();
    if parser.cursor != input.len() {
        return Err(format!(
            "Unexpected trailing datatype syntax at datatype offset {}",
            parser.cursor
        ));
    }
    Ok(descriptor)
}

/// Structurally render a descriptor without semantic validation.
///
/// This also renders historical provisional Film data for inspection. It does
/// not accept an AES record: validated Telex and Film writers reject literal
/// generic arguments before emitting any stream bytes.
#[must_use]
pub fn format_datatype_descriptor(descriptor: &DatatypeDescriptor) -> String {
    let mut output = descriptor.datatype.clone();
    if !descriptor.generics.is_empty() {
        output.push('<');
        output.push_str(
            &descriptor
                .generics
                .iter()
                .map(|argument| match argument {
                    GenericArgument::Datatype(datatype) => format_datatype_descriptor(datatype),
                    GenericArgument::NumberLiteral(value) => value.clone(),
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
        output.push('>');
    }
    if !descriptor.clarifiers.is_empty() {
        output.push('[');
        output.push_str(
            &descriptor
                .clarifiers
                .iter()
                .map(|clarifier| match clarifier.kind {
                    ClarifierKind::StringLiteral => canonical_json_string(&clarifier.value),
                    ClarifierKind::NumberLiteral => clarifier.value.clone(),
                })
                .collect::<Vec<_>>()
                .join(", "),
        );
        output.push(']');
    }
    output
}

fn validate_datatype_descriptor(
    descriptor: &DatatypeDescriptor,
    limits: &TelexLimits,
) -> Result<(), (&'static str, String)> {
    let mut items = 0;
    validate_datatype_descriptor_at_depth(descriptor, 0, &mut items, limits)
}

fn validate_datatype_descriptor_at_depth(
    descriptor: &DatatypeDescriptor,
    depth: usize,
    items: &mut usize,
    limits: &TelexLimits,
) -> Result<(), (&'static str, String)> {
    count_datatype_item(items, limits)?;
    if !valid_datatype_name(&descriptor.datatype) {
        return Err((
            "AES_INVALID_DATATYPE",
            "Datatype must be an ASCII identifier".to_owned(),
        ));
    }
    if descriptor.generics.len() > limits.max_generic_arguments {
        return Err((
            "AES_DATATYPE_LIMIT",
            limit_message(
                "max_generic_arguments",
                descriptor.generics.len(),
                limits.max_generic_arguments,
            ),
        ));
    }
    if descriptor.clarifiers.len() > limits.max_clarifier_values {
        return Err((
            "AES_DATATYPE_LIMIT",
            limit_message(
                "max_clarifier_values",
                descriptor.clarifiers.len(),
                limits.max_clarifier_values,
            ),
        ));
    }
    if !descriptor.generics.is_empty() && depth + 1 > limits.max_generic_depth {
        return Err((
            "AES_DATATYPE_DEPTH",
            limit_message("max_generic_depth", depth + 1, limits.max_generic_depth),
        ));
    }
    for argument in &descriptor.generics {
        match argument {
            GenericArgument::Datatype(nested) => {
                validate_datatype_descriptor_at_depth(nested, depth + 1, items, limits)?;
            }
            GenericArgument::NumberLiteral(_) => {
                return Err((
                    "AES_INVALID_DATATYPE",
                    "Datatype generic argument must be a datatype descriptor".to_owned(),
                ));
            }
        }
    }
    for clarifier in &descriptor.clarifiers {
        count_datatype_item(items, limits)?;
        if clarifier.kind == ClarifierKind::NumberLiteral && !valid_number_syntax(&clarifier.value)
        {
            return Err((
                "AES_INVALID_DATATYPE",
                "Invalid numeric datatype clarifier".to_owned(),
            ));
        }
    }
    Ok(())
}

fn count_datatype_item(
    items: &mut usize,
    limits: &TelexLimits,
) -> Result<(), (&'static str, String)> {
    *items += 1;
    if *items > limits.max_datatype_components {
        return Err((
            "AES_DATATYPE_LIMIT",
            limit_message(
                "max_datatype_components",
                *items,
                limits.max_datatype_components,
            ),
        ));
    }
    Ok(())
}

fn valid_datatype_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn valid_number_syntax(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut cursor = usize::from(matches!(bytes.first(), Some(b'+' | b'-')));
    let integer_start = cursor;
    while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
        cursor += 1;
    }
    let integer_digits = cursor - integer_start;
    let mut fraction_digits = 0;
    if bytes.get(cursor) == Some(&b'.') {
        cursor += 1;
        let fraction_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        fraction_digits = cursor - fraction_start;
    }
    if integer_digits == 0 && fraction_digits == 0 {
        return false;
    }
    if matches!(bytes.get(cursor), Some(b'e' | b'E')) {
        cursor += 1;
        if matches!(bytes.get(cursor), Some(b'+' | b'-')) {
            cursor += 1;
        }
        let exponent_start = cursor;
        while bytes.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        if cursor == exponent_start {
            return false;
        }
    }
    cursor == bytes.len()
}

struct DatatypeParser<'a> {
    input: &'a str,
    cursor: usize,
    items: usize,
    limits: TelexLimits,
}

impl DatatypeParser<'_> {
    fn parse_descriptor(&mut self, depth: usize) -> Result<DatatypeDescriptor, String> {
        self.count_item()?;
        self.skip_whitespace();
        let datatype = self.parse_name()?;
        self.skip_whitespace();
        let generics = if self.peek() == Some(b'<') {
            if depth + 1 > self.limits.max_generic_depth {
                return self.fail(&limit_message(
                    "max_generic_depth",
                    depth + 1,
                    self.limits.max_generic_depth,
                ));
            }
            self.parse_generics(depth)?
        } else {
            Vec::new()
        };
        self.skip_whitespace();
        let clarifiers = if self.peek() == Some(b'[') {
            self.parse_clarifiers()?
        } else {
            Vec::new()
        };
        Ok(DatatypeDescriptor {
            datatype,
            generics,
            clarifiers,
        })
    }

    fn parse_name(&mut self) -> Result<String, String> {
        let start = self.cursor;
        let Some(first) = self.peek() else {
            return self.fail("Expected datatype name");
        };
        if !first.is_ascii_alphabetic() && first != b'_' {
            return self.fail("Expected datatype name");
        }
        self.cursor += 1;
        while self
            .peek()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            self.cursor += 1;
        }
        Ok(self.input[start..self.cursor].to_owned())
    }

    fn parse_generics(&mut self, depth: usize) -> Result<Vec<GenericArgument>, String> {
        self.consume(b'<')?;
        self.skip_whitespace();
        if self.peek() == Some(b'>') {
            return self.fail("Generic argument list must not be empty");
        }
        let mut values = Vec::new();
        loop {
            self.skip_whitespace();
            let argument = GenericArgument::Datatype(self.parse_descriptor(depth + 1)?);
            values.push(argument);
            if values.len() > self.limits.max_generic_arguments {
                return self.fail(&limit_message(
                    "max_generic_arguments",
                    values.len(),
                    self.limits.max_generic_arguments,
                ));
            }
            self.skip_whitespace();
            if self.peek() == Some(b'>') {
                self.cursor += 1;
                return Ok(values);
            }
            self.consume(b',')?;
        }
    }

    fn parse_clarifiers(&mut self) -> Result<Vec<DatatypeClarifier>, String> {
        self.consume(b'[')?;
        self.skip_whitespace();
        if self.peek() == Some(b']') {
            return self.fail("Clarifier list must not be empty");
        }
        let mut values = Vec::new();
        loop {
            self.skip_whitespace();
            self.count_item()?;
            let clarifier = if self.peek() == Some(b'"') {
                let (value, end) = decode_json_string(self.input, self.cursor)
                    .map_err(|_| self.error("Invalid string clarifier"))?;
                self.cursor = end + 1;
                DatatypeClarifier {
                    kind: ClarifierKind::StringLiteral,
                    value,
                }
            } else {
                DatatypeClarifier {
                    kind: ClarifierKind::NumberLiteral,
                    value: self.parse_number(b",]")?,
                }
            };
            values.push(clarifier);
            if values.len() > self.limits.max_clarifier_values {
                return self.fail(&limit_message(
                    "max_clarifier_values",
                    values.len(),
                    self.limits.max_clarifier_values,
                ));
            }
            self.skip_whitespace();
            if self.peek() == Some(b']') {
                self.cursor += 1;
                return Ok(values);
            }
            self.consume(b',')?;
        }
    }

    fn parse_number(&mut self, delimiters: &[u8]) -> Result<String, String> {
        let start = self.cursor;
        while self
            .peek()
            .is_some_and(|byte| !delimiters.contains(&byte) && !byte.is_ascii_whitespace())
        {
            self.cursor += 1;
        }
        let value = &self.input[start..self.cursor];
        if !valid_number_syntax(value) {
            return self.fail("Expected numeric datatype argument");
        }
        Ok(value.to_owned())
    }

    fn consume(&mut self, expected: u8) -> Result<(), String> {
        self.skip_whitespace();
        if self.peek() != Some(expected) {
            return self.fail(&format!("Expected '{}'", char::from(expected)));
        }
        self.cursor += 1;
        Ok(())
    }

    fn skip_whitespace(&mut self) {
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.cursor += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.cursor).copied()
    }

    fn count_item(&mut self) -> Result<(), String> {
        self.items += 1;
        if self.items > self.limits.max_datatype_components {
            return self.fail(&limit_message(
                "max_datatype_components",
                self.items,
                self.limits.max_datatype_components,
            ));
        }
        Ok(())
    }

    fn error(&self, message: &str) -> String {
        format!("{message} at datatype offset {}", self.cursor)
    }

    fn fail<T>(&self, message: &str) -> Result<T, String> {
        Err(self.error(message))
    }
}

fn valid_span(span: &str) -> bool {
    let Some((start, end)) = span.split_once(':') else {
        return false;
    };
    if end.contains(':') || !canonical_unsigned(start) || !canonical_unsigned(end) {
        return false;
    }
    start.len() < end.len() || (start.len() == end.len() && start < end)
}

fn valid_origin(origin: &str) -> bool {
    origin.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn canonical_unsigned(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'))
}

fn valid_field_name(field: &str) -> bool {
    field.split('.').all(|segment| {
        let mut bytes = segment.bytes();
        bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
            && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

fn compare_fields(left: &str, right: &str) -> Ordering {
    match (core_rank(left), core_rank(right)) {
        (Some(left), Some(right)) => left.cmp(&right),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => left.cmp(right),
    }
}

fn has_canonical_wire_field_order(fields: &[(&str, Cow<'_, str>)]) -> bool {
    fields
        .windows(2)
        .all(|pair| compare_fields(pair[0].0, pair[1].0) != Ordering::Greater)
}

fn core_rank(field: &str) -> Option<usize> {
    match field {
        "header" => Some(0),
        "path" => Some(1),
        "kind" => Some(2),
        "tag" => Some(3),
        "datatype" => Some(4),
        "identity" => Some(5),
        "value" => Some(6),
        "origin" => Some(7),
        "span" => Some(8),
        _ => None,
    }
}

fn has_canonical_field_order(record: &TelexRecord) -> bool {
    record
        .fields
        .windows(2)
        .all(|pair| compare_fields(&pair[0].0, &pair[1].0) != Ordering::Greater)
}

struct DecodedPayload {
    value: String,
    canonical: bool,
}

fn decode_payload(payload: &str, line: usize) -> Result<DecodedPayload, TelexSyntaxError> {
    let mut value = String::new();
    let mut canonical = true;
    let mut characters = payload.char_indices().peekable();
    while let Some((_, character)) = characters.next() {
        if character != '\\' {
            let scalar = u32::from(character);
            if scalar <= 0x1f || scalar == 0x7f {
                return Err(TelexSyntaxError::new(
                    "TELEX_UNESCAPED_CONTROL",
                    "Unescaped control character in payload",
                    Some(line),
                ));
            }
            value.push(character);
            continue;
        }

        let Some((_, escape)) = characters.next() else {
            return Err(TelexSyntaxError::new(
                "TELEX_INCOMPLETE_ESCAPE",
                "Incomplete escape",
                Some(line),
            ));
        };
        match escape {
            '\\' => value.push('\\'),
            'n' => value.push('\n'),
            'r' => value.push('\r'),
            't' => value.push('\t'),
            '0' => value.push('\0'),
            'u' => {
                if characters.next().map(|(_, character)| character) != Some('{') {
                    return Err(TelexSyntaxError::new(
                        "TELEX_UNKNOWN_ESCAPE",
                        "Unknown escape: \\u",
                        Some(line),
                    ));
                }
                let mut digits = String::new();
                let mut closed = false;
                for (_, character) in characters.by_ref() {
                    if character == '}' {
                        closed = true;
                        break;
                    }
                    digits.push(character);
                }
                if !closed {
                    return Err(TelexSyntaxError::new(
                        "TELEX_UNTERMINATED_UNICODE_ESCAPE",
                        "Unterminated Unicode escape",
                        Some(line),
                    ));
                }
                if digits.is_empty()
                    || digits.len() > 6
                    || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err(TelexSyntaxError::new(
                        "TELEX_INVALID_UNICODE_ESCAPE",
                        "Invalid Unicode escape",
                        Some(line),
                    ));
                }
                let scalar = u32::from_str_radix(&digits, 16).map_err(|_| {
                    TelexSyntaxError::new(
                        "TELEX_INVALID_UNICODE_ESCAPE",
                        "Invalid Unicode escape",
                        Some(line),
                    )
                })?;
                let Some(character) = char::from_u32(scalar) else {
                    return Err(TelexSyntaxError::new(
                        "TELEX_INVALID_UNICODE_SCALAR",
                        "Unicode escape is not a scalar value",
                        Some(line),
                    ));
                };
                canonical &= digits == format!("{scalar:X}");
                if matches!(scalar, 0 | 9 | 10 | 13) {
                    canonical = false;
                }
                value.push(character);
            }
            _ => {
                return Err(TelexSyntaxError::new(
                    "TELEX_UNKNOWN_ESCAPE",
                    format!("Unknown escape: \\{escape}"),
                    Some(line),
                ));
            }
        }
    }
    Ok(DecodedPayload { value, canonical })
}

fn decode_payload_bounded(
    payload: &str,
    line: usize,
    limits: &TelexLimits,
    current: &mut usize,
) -> Result<DecodedPayload, TelexSyntaxError> {
    let decoded = decode_payload(payload, line)?;
    *current = (*current).saturating_add(decoded.value.len());
    enforce_syntax_limit(
        "max_decoded_payload_bytes",
        *current,
        limits.max_decoded_payload_bytes,
        Some(line),
    )?;
    Ok(decoded)
}

fn encode_payload_into(payload: &str, encoded: &mut String) {
    if !payload
        .bytes()
        .any(|byte| byte == b'\\' || byte <= 0x1f || byte == 0x7f)
    {
        encoded.push_str(payload);
        return;
    }
    for character in payload.chars() {
        match character {
            '\\' => encoded.push_str("\\\\"),
            '\n' => encoded.push_str("\\n"),
            '\r' => encoded.push_str("\\r"),
            '\t' => encoded.push_str("\\t"),
            '\0' => encoded.push_str("\\0"),
            character if character <= '\u{001f}' || character == '\u{007f}' => {
                encoded.push_str(&format!("\\u{{{:X}}}", u32::from(character)));
            }
            character => encoded.push(character),
        }
    }
}
