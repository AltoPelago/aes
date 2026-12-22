use std::fs;
use std::path::Path;

use aes_telex::film::{
    FILM_V1_PREAMBLE, FilmLimits, FilmStream, decode_film, decode_film_with_limits, encode_film,
    encode_film_with_limits, film_to_telex, telex_to_film,
};
use aes_telex::film_candidate_b::{decode_film_candidate_b, encode_film_candidate_b};
use aes_telex::film_candidate_c::{
    decode_film_candidate_c_validated_compact, encode_film_candidate_c,
};
use aes_telex::{
    COMPLETE_AES_PROFILE, ClarifierKind, DatatypeClarifier, DatatypeDescriptor, GenericArgument,
    PARTIAL_AES_PROFILE, TelexLimits, TelexRecord,
};
use serde_json::Value;

#[test]
fn tagged_nodes_survive_full_and_experimental_compact_carriers() {
    let telex = "telex.aes=1\n\npath=$.node\nkind=NodeLiteral\ntag=node\n\npath=$.node[0]\nkind=NodeLiteral\ntag=🌊\n";
    let film = telex_to_film(telex, &[]).expect("tagged Telex must encode");
    assert_eq!(film[8], 0x19);
    assert_eq!(
        film_to_telex(&film, &[]).expect("tagged Film must transcode"),
        telex
    );
    let stream = decode_film(&film, &[]).expect("tagged Film must decode");
    let candidate_b = encode_film_candidate_b(&stream, &[]).expect("Candidate B must retain tags");
    assert_eq!(
        decode_film_candidate_b(&candidate_b, &[]).expect("Candidate B tagged read"),
        stream
    );
    let candidate_c = encode_film_candidate_c(&stream, &[]).expect("Candidate C must retain tags");
    let compact = decode_film_candidate_c_validated_compact(&candidate_c, &[])
        .expect("Candidate C compact tagged read");
    assert_eq!(compact.record_tag(&compact.records()[1]), Some("🌊"));
    assert_eq!(compact.record_value(&compact.records()[1]), None);
    assert_eq!(compact.to_owned_unvalidated(), stream);
}

#[test]
fn empty_intrinsic_tags_survive_telex_and_film() {
    let telex = concat!(
        "telex.aes=1\n\npath=$.[\"\"]\nkind=NodeLiteral\ntag=\n",
        "\npath=$.[\"\"][0]\nkind=NodeLiteral\ntag=\n",
    );
    let film = telex_to_film(telex, &[]).expect("empty tags must encode");
    let stream = decode_film(&film, &[]).expect("empty tags must decode");
    assert_eq!(stream.records[0].get("tag"), Some(""));
    assert_eq!(stream.records[1].get("tag"), Some(""));
    assert_eq!(
        film_to_telex(&film, &[]).expect("empty tags must transcode"),
        telex
    );
    for invalid in [
        "telex.aes=1\n\npath=$.node\nkind=NodeLiteral\ntag=\n",
        "telex.aes=1\n\npath=$.[\"\"]\nkind=NodeLiteral\n",
    ] {
        let error = telex_to_film(invalid, &[]).expect_err("invalid tags must fail");
        assert_eq!(error.code, "FILM_AES_INVALID");
        assert_eq!(error.diagnostics.len(), 1);
        assert_eq!(error.diagnostics[0].code, "AES_INVALID_TAG");
    }
}

#[test]
fn film_default_empty_stream_has_exact_bytes() {
    let stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.to_owned(),
        profile_explicit: false,
        projection: None,
        projection_explicit: false,
        records: Vec::new(),
    };
    let encoded = encode_film(&stream, &[]).expect("empty Film must encode");
    assert_eq!(encoded, [FILM_V1_PREAMBLE.as_slice(), &[0x00]].concat());
    assert_eq!(
        decode_film(&encoded, &[]).expect("empty Film must decode"),
        stream
    );
}

#[test]
fn film_encoder_checks_complete_size_before_allocating_an_empty_stream() {
    let stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.to_owned(),
        profile_explicit: false,
        projection: None,
        projection_explicit: false,
        records: Vec::new(),
    };
    let limits = FilmLimits {
        max_input_bytes: FILM_V1_PREAMBLE.len(),
        ..FilmLimits::default()
    };
    let error = encode_film_with_limits(&stream, &[], &limits, &TelexLimits::default())
        .expect_err("the context byte must exceed the complete-stream byte limit");
    assert_eq!(error.code, "FILM_LIMIT_EXCEEDED");
    assert_eq!(error.component, "stream");
}

#[test]
fn film_encoder_bounds_its_payload_size_plan_before_allocation() {
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records: vec![
            TelexRecord::new(vec![
                ("path".to_owned(), "$.a".to_owned()),
                ("kind".to_owned(), "BooleanLiteral".to_owned()),
                ("value".to_owned(), "true".to_owned()),
            ]),
            TelexRecord::new(vec![
                ("path".to_owned(), "$.b".to_owned()),
                ("kind".to_owned(), "BooleanLiteral".to_owned()),
                ("value".to_owned(), "false".to_owned()),
            ]),
        ],
    };
    let sizing_plan_bytes = stream.records.len() * std::mem::size_of::<usize>();
    let limits = FilmLimits {
        max_buffered_bytes: sizing_plan_bytes - 1,
        ..FilmLimits::default()
    };
    let error = encode_film_with_limits(&stream, &[], &limits, &TelexLimits::default())
        .expect_err("the payload-size plan must remain within the encoder scratch limit");
    assert_eq!(error.code, "FILM_LIMIT_EXCEEDED");
    assert_eq!(error.component, "sizing-plan");
}

#[test]
fn complex_record_round_trips_without_telex_reconstruction() {
    let descriptor = DatatypeDescriptor {
        datatype: "list".to_owned(),
        generics: vec![GenericArgument::Datatype(DatatypeDescriptor {
            datatype: "int".to_owned(),
            generics: Vec::new(),
            clarifiers: Vec::new(),
        })],
        clarifiers: vec![DatatypeClarifier {
            kind: ClarifierKind::StringLiteral,
            value: ".".to_owned(),
        }],
    };
    let record = TelexRecord::with_datatype(
        vec![
            ("path".to_owned(), "$.items[0]".to_owned()),
            ("kind".to_owned(), "NumberLiteral".to_owned()),
            ("datatype".to_owned(), "list".to_owned()),
            ("identity".to_owned(), "binding-0".to_owned()),
            ("value".to_owned(), "42".to_owned()),
            (
                "origin".to_owned(),
                "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    .to_owned(),
            ),
            ("span".to_owned(), "10:20".to_owned()),
            ("x.example.note".to_owned(), "café".to_owned()),
        ],
        descriptor,
    );
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records: vec![record],
    };
    let encoded = encode_film(&stream, &["x.example.note"]).expect("Film must encode");
    let decoded =
        decode_film(&encoded, &["x.example.note"]).expect("Film must decode and validate");
    assert_eq!(decoded, stream);
    assert_eq!(
        encode_film(&decoded, &["x.example.note"]).expect("Film must re-encode"),
        encoded
    );
}

#[test]
fn logical_datatype_fields_are_not_encoded_as_extensions() {
    let descriptor = DatatypeDescriptor {
        datatype: "list".to_owned(),
        generics: vec![GenericArgument::Datatype(DatatypeDescriptor {
            datatype: "int".to_owned(),
            generics: Vec::new(),
            clarifiers: Vec::new(),
        })],
        clarifiers: vec![DatatypeClarifier {
            kind: ClarifierKind::StringLiteral,
            value: ".".to_owned(),
        }],
    };
    let record = TelexRecord::with_datatype(
        vec![
            ("path".to_owned(), "$.items".to_owned()),
            ("kind".to_owned(), "ListNode".to_owned()),
            ("datatype".to_owned(), "list".to_owned()),
            ("generics".to_owned(), "[int]".to_owned()),
            ("clarifiers".to_owned(), "[\".\"]".to_owned()),
        ],
        descriptor,
    );
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records: vec![record],
    };

    let encoded = encode_film(&stream, &[]).expect("logical datatype fields must be core fields");
    let decoded = decode_film(&encoded, &[]).expect("encoded datatype must decode");
    assert!(decoded.records[0].datatype().is_some());
    assert_eq!(decoded.records[0].get("generics"), None);
    assert_eq!(decoded.records[0].get("clarifiers"), None);
}

#[test]
fn all_assigned_kind_codes_round_trip() {
    let kinds = [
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
        "SymbolicLiteral",
        "CloneReference",
        "PointerReference",
    ];
    let values = [
        "text",
        "1",
        "Infinity",
        "NaN",
        "notSet",
        "true",
        "yes",
        "cafe",
        "ff",
        "payload",
        ".",
        "$.source",
        "2025-01-01",
        "09:30",
        "2025-01-01T09:30",
        "2025-01-01T09:30&local",
        "",
        "",
        "",
        "",
        "symbol",
        "$.source",
        "$.source",
    ];
    let records = kinds
        .iter()
        .zip(values)
        .enumerate()
        .map(|(index, (kind, value))| {
            let mut fields = vec![
                ("path".to_owned(), format!("$.item{index}")),
                ("kind".to_owned(), (*kind).to_owned()),
            ];
            if *kind == "NodeLiteral" {
                fields.push(("tag".to_owned(), format!("item{index}")));
            } else if !["ObjectNode", "ListNode", "TupleLiteral"].contains(kind) {
                fields.push(("value".to_owned(), value.to_owned()));
            }
            TelexRecord::new(fields)
        })
        .collect::<Vec<_>>();
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records,
    };
    let encoded = encode_film(&stream, &[]).expect("all kinds must encode");
    let decoded = decode_film(&encoded, &[]).expect("all kinds must decode");
    assert_eq!(decoded, stream);
}

#[test]
fn telex_transcoding_preserves_explicit_context_and_order() {
    let telex = concat!(
        "telex.aes=1\n",
        "profile=aes.partial.v1\n",
        "projection=aeon.document.v1\n\n",
        "header=$.mode\n",
        "kind=StringLiteral\n",
        "value=strict\n\n",
        "path=$.answer\n",
        "kind=NumberLiteral\n",
        "value=42\n"
    );
    let film = telex_to_film(telex, &[]).expect("Telex must transcode");
    assert_eq!(
        film_to_telex(&film, &[]).expect("Film must transcode"),
        telex
    );
}

#[test]
fn header_subtrees_stay_contiguous_even_with_a_partial_body() {
    for profile in [COMPLETE_AES_PROFILE, PARTIAL_AES_PROFILE] {
        let document = |paths: &[&str]| {
            let mut text = format!("telex.aes=1\nprofile={profile}\nprojection=aeon.document.v1\n");
            for path in paths {
                let kind = if *path == "$.list" {
                    "ListNode"
                } else {
                    "ObjectNode"
                };
                text.push_str(&format!("\nheader={path}\nkind={kind}\n"));
            }
            text
        };
        for paths in [
            &["$.a", "$.b", "$.a.child"][..],
            &["$.a.child", "$.a"],
            &["$.a", "$.a.x", "$.a.@.meta"],
            &["$.list", "$.list[1]", "$.list[0]"],
        ] {
            let text = document(paths);
            let result = aes_telex::validate_telex(&text, &[]).expect("valid syntax");
            assert!(
                result
                    .diagnostics
                    .iter()
                    .any(|d| d.code == "AES_HEADER_ORDER")
            );
            assert!(telex_to_film(&text, &[]).is_err());
        }
        let valid = document(&[
            "$.a",
            "$.a.@.meta",
            "$.a.x",
            "$.list",
            "$.list[0]",
            "$.list[1]",
        ]);
        assert!(telex_to_film(&valid, &[]).is_ok());
    }
}

#[test]
fn all_film_readers_preserve_plane_relative_header_members() {
    use aes_telex::film::decode_film_with_limits_path_arena;
    use aes_telex::film_candidate_c::decode_film_candidate_c;

    let telex = concat!(
        "telex.aes=1\nprojection=aeon.document.v1\n\n",
        "header=$.version\nkind=StringLiteral\nvalue=1\n\n",
        "header=$.[\"aeon:version\"]\nkind=StringLiteral\nvalue=literal\n\n",
        "header=$.[\"\"]\nkind=ObjectNode\n\n",
        "header=$.extra\nkind=NodeLiteral\ntag=extra\n\n",
        "path=$.version\nkind=StringLiteral\nvalue=body\n"
    );
    let expected = FilmStream::from(&aes_telex::parse_telex(telex).expect("parse header fixture"));
    let bytes = telex_to_film(telex, &[]).expect("encode Film");
    assert_eq!(
        film_to_telex(&bytes, &[]).expect("transcode to Telex"),
        telex
    );
    assert_eq!(decode_film(&bytes, &[]).expect("decode Film"), expected);
    assert_eq!(
        decode_film_with_limits_path_arena(
            &bytes,
            &[],
            &FilmLimits::default(),
            &TelexLimits::default()
        )
        .expect("decode Film with path arena"),
        expected
    );
    let b = encode_film_candidate_b(&expected, &[]).expect("encode Candidate B");
    assert_eq!(
        decode_film_candidate_b(&b, &[]).expect("decode Candidate B"),
        expected
    );
    let c = encode_film_candidate_c(&expected, &[]).expect("encode Candidate C");
    assert_eq!(
        decode_film_candidate_c(&c, &[]).expect("decode Candidate C"),
        expected
    );
    for invalid in ["$[0]", "$.<aeon>.version", "$.missing.child"] {
        assert!(telex_to_film(&telex.replacen("$.version", invalid, 1), &[]).is_err());
    }
}

#[test]
fn malformed_or_noncanonical_frames_fail_closed() {
    let cases = [
        (&b"O__\xff"[..], "FILM_TRUNCATED"),
        (&b"BAD!!\x00"[..], "FILM_INVALID_PREAMBLE"),
        (&b"O__\xff\x01"[..], "FILM_TRUNCATED"),
        (&b"O__\xff\x01\x80\x00"[..], "FILM_INVALID_CONTEXT"),
        (&b"O__\xff\x01\x04"[..], "FILM_INVALID_CONTEXT"),
        (&b"O__\xff\x01\x00\x00"[..], "FILM_NONCANONICAL"),
        (&b"O__\xff\x01\x00\x01\x00"[..], "FILM_TRUNCATED"),
    ];
    for (input, code) in cases {
        let error = decode_film(input, &[]).expect_err("input must fail");
        assert_eq!(error.code, code, "input: {input:?}");
    }
}

#[test]
fn film_limits_apply_before_record_decode() {
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records: vec![TelexRecord::new(vec![
            ("path".to_owned(), "$.value".to_owned()),
            ("kind".to_owned(), "StringLiteral".to_owned()),
            ("value".to_owned(), "payload".to_owned()),
        ])],
    };
    let encoded = encode_film(&stream, &[]).expect("Film must encode");
    let limits = FilmLimits {
        max_record_bytes: 1,
        ..FilmLimits::default()
    };
    let error = decode_film_with_limits(&encoded, &[], &limits, &TelexLimits::default())
        .expect_err("oversized record must fail");
    assert_eq!(error.code, "FILM_LIMIT_EXCEEDED");
    assert_eq!(error.component, "record");
}

#[test]
fn unknown_extensions_require_registration() {
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.to_owned(),
        profile_explicit: true,
        projection: None,
        projection_explicit: false,
        records: vec![TelexRecord::new(vec![
            ("path".to_owned(), "$.value".to_owned()),
            ("kind".to_owned(), "StringLiteral".to_owned()),
            ("value".to_owned(), "payload".to_owned()),
            ("x.example.claim".to_owned(), "yes".to_owned()),
        ])],
    };
    let error =
        encode_film(&stream, &[]).expect_err("unregistered extension must fail semantic encoding");
    assert_eq!(error.code, "FILM_AES_INVALID");
    encode_film(&stream, &["x.example.claim"]).expect("registered extension must encode");
}

#[test]
fn development_telex_semantic_examples_round_trip_through_film() {
    let suite_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/telex/v1/suites/02-event-and-profile-validation.json");
    let suite: Value = serde_json::from_str(
        &fs::read_to_string(suite_path).expect("Telex CTS suite must be readable"),
    )
    .expect("Telex CTS suite must be JSON");
    let mut exercised = 0_usize;
    for vector in suite["tests"]
        .as_array()
        .expect("Telex CTS tests must be an array")
    {
        if vector["operation"] != "validate" || vector["expected"]["valid"] != true {
            continue;
        }
        let id = vector["id"].as_str().expect("vector id must be a string");
        let telex = vector["input"]["telex"]
            .as_str()
            .expect("Telex input must be a string");
        let registered = vector["input"]["registered_fields"]
            .as_array()
            .map(|fields| {
                fields
                    .iter()
                    .map(|field| field.as_str().expect("registered field must be a string"))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let film = telex_to_film(telex, &registered)
            .unwrap_or_else(|error| panic!("{id}: Film encoding failed: {error}"));
        let round_trip = film_to_telex(&film, &registered)
            .unwrap_or_else(|error| panic!("{id}: Film decoding failed: {error}"));
        assert_eq!(round_trip, telex, "{id}");
        exercised = exercised.saturating_add(1);
    }
    assert_eq!(exercised, 12, "unexpected valid Telex CTS example count");
}
