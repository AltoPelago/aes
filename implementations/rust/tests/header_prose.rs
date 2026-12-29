use aes_telex::{
    self as aes, AEON_DOCUMENT_PROJECTION, COMPLETE_AES_PROFILE, PARTIAL_AES_PROFILE, TelexLimits,
    film::{self, FilmStream},
    v2::{self, Carrier, Nodes, Reader},
};

fn check(source: &str, nodes: Nodes) -> FilmStream {
    let t = TelexLimits::default();
    let f = film::FilmLimits::default();
    let stream = v2::read_telex(source, nodes, &t).expect("Telex 2");
    let text = v2::write_telex(&stream, nodes, &t).expect("text");
    let data = v2::write_film(&stream, nodes, &f, &t).expect("binary");
    assert_eq!(text, source);
    assert!(aes::parse_telex(&text).is_err());
    assert!(film::decode_film(&data, &[]).is_err());
    for (carrier, bytes) in [
        (Carrier::Telex, text.as_bytes()),
        (Carrier::Film, &data[..]),
    ] {
        for i in 0..=bytes.len() {
            let mut decoder = Reader::new(carrier, nodes, f, t);
            decoder.push(&bytes[..i]).expect("first");
            decoder.push(&bytes[i..]).expect("last");
            assert_eq!(decoder.finish().expect("frame"), stream);
        }
    }
    stream
}

#[test]
fn editions_and_models() {
    let source = "telex.aes=2\nprojection=aeon.document.v1\n\nheader=$.summary\nkind=ProseLiteral\ndatatype=prose\nvalue=Hello😀\n\npath=$.summary\nkind=StringLiteral\nvalue=  Hello\n";
    let stream = check(source, Nodes::Tagged);
    assert_eq!(stream.profile, COMPLETE_AES_PROFILE);
    assert!(!stream.profile_explicit);
    assert_eq!(stream.projection.as_deref(), Some(AEON_DOCUMENT_PROJECTION));
    assert!(v2::read_telex("telex.aes=1\n\n", Nodes::Tagged, &Default::default()).is_err());
    let indexed = "telex.aes=2\n\npath=$.x\nkind=NodeLiteral\n";
    check(indexed, Nodes::Indexed);
    let heads = format!(
        "{indexed}\npath=$.x[0]\nkind=NodeHead\nvalue=x\n\npath=$.x[0][0]\nkind=ProseLiteral\nvalue=Hi\n\npath=$.x[1]\nkind=NodeHead\nvalue=y\n"
    );
    let stream = check(&heads, Nodes::Indexed);
    let physical = Default::default();
    let logical = Default::default();
    let data = v2::write_film(&stream, Nodes::Indexed, &physical, &logical).expect("indexed");
    assert!(v2::read_film(&data, Nodes::Tagged, &physical, &logical).is_err());
    assert!(v2::read_film(&data[..data.len() - 1], Nodes::Indexed, &physical, &logical).is_err());
    assert!(
        v2::read_telex(
            &heads.replace("kind=NodeHead", "kind=StringLiteral"),
            Nodes::Indexed,
            &logical
        )
        .is_err()
    );
    assert!(
        v2::read_telex(
            &heads.replace("kind=NodeLiteral", "kind=ListNode"),
            Nodes::Indexed,
            &logical
        )
        .is_err()
    );
    check(
        "telex.aes=2\n\npath=$.x\nkind=NodeLiteral\ntag=x\n",
        Nodes::Tagged,
    );
}

#[test]
fn validate_without_repair_before_writing() {
    for value in [" Hello", "hi\r", "a\n \nb", "\tA\n\tB", "a\n"] {
        assert!(!v2::valid_prose(value));
    }
    for value in ["", "A\n\n  B", "A  ", "\tA\n B"] {
        assert!(v2::valid_prose(value));
    }
    let stream = FilmStream {
        profile: PARTIAL_AES_PROFILE.into(),
        profile_explicit: true,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records: vec![aes::TelexRecord::new(vec![
            ("header".into(), "$.x".into()),
            ("kind".into(), "ProseLiteral".into()),
            ("value".into(), " bad".into()),
        ])],
    };
    let before = stream.clone();
    let t = TelexLimits::default();
    assert_eq!(
        v2::write_telex(&stream, Nodes::Indexed, &t)
            .expect_err("invalid")
            .code(),
        "AES_INVALID_VALUE"
    );
    assert!(v2::write_film(&stream, Nodes::Indexed, &Default::default(), &t).is_err());
    assert_eq!(stream, before);

    let mut reader = Reader::new(
        Carrier::Telex,
        Nodes::Tagged,
        Default::default(),
        TelexLimits {
            max_input_bytes: 4,
            ..t
        },
    );
    assert!(reader.push(b"telex").is_err());
    assert!(reader.finish().is_err());
}

#[test]
fn partial_heads_still_require_an_index_and_unique_fields() {
    let limits = TelexLimits::default();
    let nodes = Nodes::Indexed;
    let mut stream = v2::read_telex(
        "telex.aes=2\nprofile=aes.partial.v1\n\npath=$.x[0]\nkind=NodeHead\nvalue=a\n",
        nodes,
        &limits,
    )
    .expect("valid partial head");
    let fields = stream.records[0].fields().to_vec();
    for path in ["$.x", "$.x.@.a"] {
        let mut row = fields.clone();
        row[0].1 = path.into();
        stream.records[0] = aes::TelexRecord::new(row);
        assert_eq!(
            v2::validate(&stream, nodes, &limits)
                .expect_err("invalid head address")
                .code(),
            "AES_INVALID_NODE_HEAD"
        );
    }
    for field in &fields {
        let mut row = fields.clone();
        row.push(field.clone());
        stream.records[0] = aes::TelexRecord::new(row);
        assert!(v2::Events::import(stream.clone(), nodes, &limits).is_err());
    }
}

#[test]
fn buffered_film_limit_is_cumulative_and_terminal() {
    let physical = film::FilmLimits {
        max_buffered_bytes: 8,
        ..Default::default()
    };
    let mut reader = Reader::new(
        Carrier::Film,
        Nodes::Indexed,
        physical,
        TelexLimits::default(),
    );
    reader.push(&[0; 4]).expect("within buffer limit");
    reader.push(&[0; 4]).expect("within buffer limit");
    assert_eq!(
        reader.push(&[0]).expect_err("excess buffered byte").code(),
        "FILM_LIMIT_EXCEEDED"
    );
    assert!(reader.finish().is_err());
}

fn event_codes(profile: &str, nodes: Nodes, fields: &[(&str, &str)]) -> Vec<&'static str> {
    let event = aes::TelexRecord::new(
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    );
    let result = v2::validate_records(&[event], profile, None, nodes, &[], &TelexLimits::default());
    assert_eq!(result.profile, profile);
    assert_eq!(result.valid, result.diagnostics.is_empty());
    result.diagnostics.iter().map(|d| d.code).collect()
}

#[test]
fn event_root_requires_a_member_only_in_a_complete_body() {
    let root = [("path", "$"), ("kind", "StringLiteral"), ("value", "")];
    for nodes in [Nodes::Tagged, Nodes::Indexed] {
        assert_eq!(
            event_codes(COMPLETE_AES_PROFILE, nodes, &root),
            ["AES_INVALID_PATH", "AES_MISSING_PARENT"]
        );
        assert_eq!(
            event_codes(PARTIAL_AES_PROFILE, nodes, &root),
            ["AES_INVALID_PATH"]
        );
        let empty_key = [("path", r#"$.[""]"#), root[1], root[2]];
        assert!(event_codes(COMPLETE_AES_PROFILE, nodes, &empty_key).is_empty());
        let malformed = [("path", "$."), root[1], root[2]];
        assert_eq!(
            event_codes(COMPLETE_AES_PROFILE, nodes, &malformed),
            ["AES_INVALID_PATH"]
        );
    }
}

#[test]
fn event_partial_head_checks_value_before_position() {
    let head = [("path", "$.head"), ("kind", "NodeHead"), ("value", "item")];
    assert_eq!(
        event_codes(PARTIAL_AES_PROFILE, Nodes::Indexed, &head[..2]),
        ["AES_MISSING_VALUE"]
    );
    assert_eq!(
        event_codes(PARTIAL_AES_PROFILE, Nodes::Indexed, &head),
        ["AES_INVALID_NODE_HEAD"]
    );
    let mut codes = event_codes(COMPLETE_AES_PROFILE, Nodes::Indexed, &head[..2]);
    codes.sort_unstable();
    assert_eq!(codes, ["AES_INVALID_NODE_HEAD", "AES_MISSING_VALUE"]);
}

#[test]
fn telex_two_syntax_and_record_validity_are_independent() {
    let limits = TelexLimits::default();
    let text = "telex.aes=2\n\npath=$.item\nkind=NodeLiteral\n";
    let parsed = v2::parse_telex(text, &limits).expect("syntactically valid");
    assert_eq!(parsed.version, "2");
    assert!(parsed.canonical);
    assert!(!parsed.profile_explicit);
    let report = v2::validate_telex(text, Nodes::Tagged, &[], &limits).expect("tagged diagnostics");
    assert!(!report.valid);
    assert_eq!(report.diagnostics[0].code, "AES_INVALID_TAG");
    assert_eq!(
        v2::canonicalize_telex(text, Nodes::Tagged, &[], &limits)
            .expect_err("missing tag")
            .code(),
        "AES_INVALID_TAG"
    );
    // The separately selected indexed mapping permits a zero-head node.
    assert_eq!(
        v2::canonicalize_telex(text, Nodes::Indexed, &[], &limits).expect("zero-head indexed node"),
        text
    );
    assert_eq!(
        v2::parse_telex("telex.aes=1\n", &limits)
            .expect_err("Telex 1 preamble")
            .code,
        "TELEX_INVALID_PREAMBLE"
    );
}

#[test]
fn telex_two_canonicalization_preserves_context_extensions_and_empty_prose() {
    let limits = TelexLimits::default();
    let text = "telex.aes=2\r\nprojection=aeon.document.v1\r\nprofile=aes.partial.v1\r\n\r\n\
                kind=ProseLiteral\r\nheader=$.summary\r\nx.test=yes\r\nvalue=\r\n";
    let expected = "telex.aes=2\nprofile=aes.partial.v1\nprojection=aeon.document.v1\n\n\
                    header=$.summary\nkind=ProseLiteral\nvalue=\nx.test=yes\n";
    assert!(
        !v2::parse_telex(text, &limits)
            .expect("CRLF syntax")
            .canonical
    );
    assert_eq!(
        v2::canonicalize_telex(text, Nodes::Tagged, &[], &limits)
            .expect_err("unregistered extension")
            .code(),
        "AES_UNKNOWN_FIELD"
    );
    for input in [text, expected] {
        assert_eq!(
            v2::canonicalize_telex(input, Nodes::Tagged, &["x.test"], &limits)
                .expect("registered extension"),
            expected
        );
    }
    assert!(
        v2::parse_telex(expected, &limits)
            .expect("canonical syntax")
            .canonical
    );
}

#[test]
fn telex_two_canonicalization_checks_input_output_and_structural_limits() {
    let text = "telex.aes=2";
    let limits = TelexLimits {
        max_input_bytes: text.len(),
        ..Default::default()
    };
    assert!(v2::parse_telex(text, &limits).is_ok());
    // The required final LF adds one byte.
    let error = v2::canonicalize_telex(text, Nodes::Tagged, &[], &limits)
        .expect_err("final LF exceeds input limit");
    assert!(
        matches!(error, v2::Error::Write(e) if e.counter == Some("max_input_bytes")
        && e.observed == Some(text.len() + 1))
    );

    let limits = TelexLimits {
        max_path_depth: 1,
        ..Default::default()
    };
    let text = "telex.aes=2\nprofile=aes.partial.v1\n\npath=$.a.b\nkind=ListNode\n";
    let report = v2::validate_telex(text, Nodes::Tagged, &[], &limits).expect("path diagnostics");
    assert_eq!(report.diagnostics[0].code, "AES_LIMIT_EXCEEDED");
    let error = v2::canonicalize_telex(text, Nodes::Tagged, &[], &limits)
        .expect_err("path depth exceeds limit");
    assert!(
        matches!(error, v2::Error::Write(e) if e.code == "TELEX_LIMIT_EXCEEDED"
        && e.counter == Some("max_path_depth"))
    );
}

#[test]
fn film_registration_is_explicit_for_each_read_and_write() {
    let text = "telex.aes=2\nprofile=aes.partial.v1\n\npath=$.a.b\nkind=ProseLiteral\nvalue=Hello\nx.example.note=café\n";
    let physical = film::FilmLimits::default();
    let logical = TelexLimits::default();
    let nodes = Nodes::Tagged;
    let fields = &["x.example.note"];
    let stream = FilmStream::from(v2::parse_telex(text, &logical).expect("Telex syntax"));
    let wire = v2::write_film_with_fields(&stream, nodes, fields, &physical, &logical)
        .expect("registered encoder");
    let decoded = v2::read_film_with_fields(&wire, nodes, fields, &physical, &logical)
        .expect("registered decoder");
    assert_eq!(decoded, stream);
    assert_eq!(
        v2::write_telex_with_fields(&decoded, nodes, fields, &logical).expect("Telex"),
        text
    );
    for error in [
        v2::write_film(&stream, nodes, &physical, &logical).expect_err("unregistered write"),
        v2::read_film(&wire, nodes, &physical, &logical).expect_err("unregistered read"),
        v2::write_telex(&decoded, nodes, &logical).expect_err("unregistered Telex"),
    ] {
        assert_eq!(error.code(), "AES_UNKNOWN_FIELD");
    }
}

#[test]
fn raw_descriptor_components_cannot_bypass_native_validation() {
    let limits = TelexLimits::default();
    let fields = &["x.example.note"];
    let mut stream = v2::read_telex("telex.aes=2\n", Nodes::Tagged, &limits).expect("empty");
    for component in ["generics", "clarifiers"] {
        for typed in [false, true] {
            let mut raw = vec![
                ("path".into(), "$.a".into()),
                ("kind".into(), "ObjectNode".into()),
                ("x.example.note".into(), "abc".into()),
                (component.into(), "bad".into()),
            ];
            if typed {
                raw.push(("datatype".into(), "custom".into()));
            }
            stream.records = vec![aes::TelexRecord::new(raw)];
            for nodes in [Nodes::Tagged, Nodes::Indexed] {
                assert_eq!(
                    v2::write_telex_with_fields(&stream, nodes, fields, &limits)
                        .expect_err("raw components")
                        .code(),
                    "AES_DATATYPE_COMPONENTS"
                );
                assert_eq!(
                    v2::write_film_with_fields(
                        &stream,
                        nodes,
                        fields,
                        &Default::default(),
                        &limits
                    )
                    .expect_err("raw components")
                    .code(),
                    "AES_DATATYPE_COMPONENTS"
                );
            }
        }
    }
}

#[test]
fn film_extension_sorting_shares_the_sizing_plan_budget() {
    let limits = TelexLimits::default();
    let nodes = Nodes::Tagged;
    let mut stream = v2::read_telex("telex.aes=2\n", nodes, &limits).expect("empty");
    let keys: Vec<_> = ('a'..='z').rev().map(|key| format!("x.a.{key}")).collect();
    let names: Vec<_> = keys.iter().map(String::as_str).collect();
    let mut raw = vec![
        ("path".into(), "$.a".into()),
        ("kind".into(), "ObjectNode".into()),
    ];
    raw.extend(keys.iter().map(|name| (name.clone(), String::new())));
    stream.records.push(aes::TelexRecord::new(raw.clone()));
    let encode = |budget| {
        v2::write_film_with_fields(
            &stream,
            nodes,
            &names,
            &film::FilmLimits {
                max_buffered_bytes: budget,
                ..Default::default()
            },
            &limits,
        )
    };
    let wire = encode(usize::MAX).expect("encode");
    let scratch =
        std::mem::size_of::<usize>() + std::mem::size_of::<&(String, String)>() * names.len();
    // On 32-bit platforms the wire payload itself dominates sort storage.
    if scratch > wire.len() {
        assert_eq!(encode(scratch).expect("inclusive"), wire);
        assert_eq!(
            encode(scratch - 1).expect_err("scratch").code(),
            "FILM_LIMIT_EXCEEDED"
        );
    }
    let sorted = v2::read_film_with_fields(&wire, nodes, &names, &Default::default(), &limits)
        .expect("canonical extensions");
    assert_eq!(sorted.records[0].get("x.a.z"), Some(""));
    raw.push(("x.a.a".into(), "twice".into()));
    stream.records[0] = aes::TelexRecord::new(raw);
    assert_eq!(
        v2::write_film_with_fields(&stream, nodes, &names, &Default::default(), &limits)
            .expect_err("duplicate")
            .code(),
        "AES_INVALID_EVENT"
    );
}

#[test]
fn complete_heads_check_the_parent_before_placement() {
    let codes = |path| {
        event_codes(
            COMPLETE_AES_PROFILE,
            Nodes::Indexed,
            &[("path", path), ("kind", "NodeHead"), ("value", "tag")],
        )
    };
    assert_eq!(codes("$.n.k"), ["AES_MISSING_PARENT"]);
    assert_eq!(codes("$.n[0]"), ["AES_MISSING_PARENT"]);
    assert_eq!(
        codes("$[0]"),
        ["AES_INVALID_NODE_HEAD", "AES_MISSING_PARENT"]
    );
    assert_eq!(codes("$.n"), ["AES_INVALID_NODE_HEAD"]);
}

#[test]
fn repeated_segment_errors_retain_one_path_per_address() {
    for width in [32, 64] {
        let limits = TelexLimits {
            max_key_segment_codepoints: 1,
            ..Default::default()
        };
        let path = format!("${}", ".xx".repeat(width));
        let input =
            format!("telex.aes=2\nprofile=aes.partial.v1\n\npath={path}\nkind=ObjectNode\n");
        let r = v2::validate_telex(&input, Nodes::Tagged, &[], &limits).expect("syntax");
        assert_eq!(r.diagnostics.len(), width);
        assert!(
            r.diagnostics
                .iter()
                .all(|d| d.record == Some(0) && d.counter == Some("max_key_segment_codepoints"))
        );
        assert_eq!(
            r.diagnostics
                .iter()
                .filter_map(|d| d.path.as_deref())
                .collect::<Vec<_>>(),
            [path.as_str()]
        );
        assert_eq!(
            v2::canonicalize_telex(&input, Nodes::Tagged, &[], &limits)
                .expect_err("limit")
                .code(),
            "TELEX_LIMIT_EXCEEDED"
        );
    }
}
