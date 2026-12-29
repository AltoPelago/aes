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
