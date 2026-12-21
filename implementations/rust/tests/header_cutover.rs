use aes_telex::film::{FilmLimits, FilmStream, decode_film};
use aes_telex::header_cutover::{
    self, CANONICAL_HEADER_MAPPING_REVISION, Context, LEGACY_FILM_LAYOUT_REVISION,
    LEGACY_HEADER_MAPPING_REVISION, MigrationEvidence, REVISED_HEADER_MAPPING_REVISION, ReadError,
    ReprojectionContext, TAGGED_FILM_LAYOUT_REVISION, VerifiedMappingBinding,
};
use aes_telex::{
    AEON_DOCUMENT_PROJECTION, COMPLETE_AES_PROFILE, ClarifierKind, DatatypeClarifier,
    DatatypeDescriptor, GenericArgument, PARTIAL_AES_PROFILE, TelexLimits, TelexRecord,
    validate_telex,
};

const LEGACY: Context<'_> = Context {
    input_mapping_revision: Some(LEGACY_HEADER_MAPPING_REVISION),
    route_mapping_revision: Some(LEGACY_HEADER_MAPPING_REVISION),
    require_document_projection: false,
};
const REVISED: Context<'_> = Context {
    input_mapping_revision: Some(REVISED_HEADER_MAPPING_REVISION),
    route_mapping_revision: Some(REVISED_HEADER_MAPPING_REVISION),
    require_document_projection: false,
};
const CANONICAL: Context<'_> = Context {
    input_mapping_revision: Some(CANONICAL_HEADER_MAPPING_REVISION),
    route_mapping_revision: Some(CANONICAL_HEADER_MAPPING_REVISION),
    require_document_projection: false,
};
const PROJECTION: Option<&str> = Some(AEON_DOCUMENT_PROJECTION);
const OVERLAP_FILM: &str = "4f5f5fff01021061656f6e2e646f63756d656e742e76311901010f242e5b2261656f6e3a6d6f6465225d06737472696374";
const FORWARD: ReprojectionContext<'_> = ReprojectionContext {
    source_mapping_revision: Some(LEGACY_HEADER_MAPPING_REVISION),
    target_mapping_revision: Some(REVISED_HEADER_MAPPING_REVISION),
};
const REVERSE: ReprojectionContext<'_> = ReprojectionContext {
    source_mapping_revision: Some(REVISED_HEADER_MAPPING_REVISION),
    target_mapping_revision: Some(LEGACY_HEADER_MAPPING_REVISION),
};

fn hex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16).expect("golden Film hex"))
        .collect()
}

fn telex(rows: &str) -> String {
    format!("telex.aes=1\nprojection=aeon.document.v1\n\n{rows}\n")
}

fn row(fields: &[(&str, &str)]) -> TelexRecord {
    TelexRecord::new(
        fields
            .iter()
            .map(|(k, v)| ((*k).into(), (*v).into()))
            .collect(),
    )
}

fn logical(records: &[TelexRecord], profile: &str) -> Result<(), ReadError> {
    header_cutover::validate_records(
        records,
        &REVISED,
        profile,
        PROJECTION,
        &[],
        &TelexLimits::default(),
    )
}

#[test]
fn default_telex_validation_uses_revised_header_members() {
    let limits = TelexLimits::default();
    let revised = telex("header=$.poem\nkind=ObjectNode");
    assert!(validate_telex(&revised, &[]).expect("Telex framing").valid);
    let encoded = aes_telex::encode_telex_with_projection_and_limits(
        &[row(&[("header", "$.poem"), ("kind", "ObjectNode")])],
        None,
        PROJECTION,
        &limits,
    )
    .expect("default Telex writer accepts revised header");
    assert_eq!(encoded, telex("header=$.poem\nkind=ObjectNode"));
    assert!(header_cutover::read_telex(&revised, &REVISED, &[], &limits).is_ok());
    assert_eq!(
        header_cutover::read_telex(&revised, &LEGACY, &[], &limits)
            .expect_err("legacy mapping requires a synthetic root member")
            .code(),
        "AES_INVALID_HEADER_PATH"
    );

    // The old spelling remains a valid *literal* revised header member.
    // An explicitly pinned legacy reader assigns it a different native address.
    let overlapping = telex("header=$.[\"aeon:poem\"]\nkind=ObjectNode");
    assert!(
        validate_telex(&overlapping, &[])
            .expect("Telex framing")
            .valid
    );
    assert_eq!(
        header_cutover::read_telex(&overlapping, &REVISED, &[], &limits)
            .expect("revised literal member")
            .native_addresses,
        [r#"$.<"aeon">.["aeon:poem"]"#]
    );
    assert_eq!(
        header_cutover::read_telex(&overlapping, &LEGACY, &[], &limits)
            .expect("legacy synthetic member")
            .native_addresses,
        [r#"$.<"aeon">.poem"#]
    );

    assert!(
        validate_telex(&telex("header=$.[\"\"]\nkind=ObjectNode"), &[])
            .expect("Telex framing")
            .valid
    );
    let invalid =
        validate_telex(&telex("header=$.[0]\nkind=ObjectNode"), &[]).expect("Telex framing");
    assert!(
        invalid
            .diagnostics
            .iter()
            .any(|item| item.code == "AES_INVALID_HEADER_PATH")
    );
}

#[test]
fn canonical_pin_selects_revised_mapping_but_cannot_mix_with_proposal_pin() {
    let records = vec![row(&[("header", "$.poem"), ("kind", "ObjectNode")])];
    header_cutover::validate_records(
        &records,
        &CANONICAL,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &TelexLimits::default(),
    )
    .expect("canonical pin accepts revised header");
    let mixed = Context {
        route_mapping_revision: Some(REVISED_HEADER_MAPPING_REVISION),
        ..CANONICAL
    };
    let error = header_cutover::validate_records(
        &records,
        &mixed,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &TelexLimits::default(),
    )
    .expect_err("different exact revision must be rejected");
    assert_eq!(error.code(), "AES_COMPAT_MAPPING_MISMATCH");
}

fn staged_stream(records: Vec<TelexRecord>) -> FilmStream {
    FilmStream {
        profile: COMPLETE_AES_PROFILE.into(),
        profile_explicit: true,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records,
    }
}

fn verified_binding(revision: &str, claim_id: &str) -> VerifiedMappingBinding {
    VerifiedMappingBinding {
        mapping_revision: revision.to_owned(),
        claim_id: claim_id.to_owned(),
    }
}

#[test]
fn migration_gate_requires_authenticated_source_binding_and_same_content_claim() {
    let opaque = [7_u8, 8, 9];
    let claim_id = "sha256:protected-stream";
    let evidence = MigrationEvidence {
        claim_id,
        mapping_binding: Some(opaque.as_slice()),
    };
    for context in [FORWARD, REVERSE] {
        let source = context.source_mapping_revision.expect("source pin");
        header_cutover::admit_migration_evidence(
            &evidence,
            &context,
            |binding| {
                assert_eq!(binding, opaque);
                Ok::<_, ()>(Some(verified_binding(source, claim_id)))
            },
            |id| {
                assert_eq!(id, claim_id);
                Ok::<_, ()>(true)
            },
        )
        .expect("authenticated matching claim");
    }

    let content_calls = std::cell::Cell::new(0);
    for verified in [
        None,
        Some(verified_binding(REVISED_HEADER_MAPPING_REVISION, claim_id)),
        Some(verified_binding(
            LEGACY_HEADER_MAPPING_REVISION,
            "other-claim",
        )),
    ] {
        let error = header_cutover::admit_migration_evidence(
            &evidence,
            &FORWARD,
            |_| Ok::<_, ()>(verified),
            |_| {
                content_calls.set(content_calls.get() + 1);
                Ok::<_, ()>(true)
            },
        )
        .expect_err("missing or wrong authenticated binding");
        assert_eq!(
            (error.code(), error.stage()),
            ("AES_INTEGRITY_MAPPING_BINDING_REQUIRED", "integrity")
        );
    }
    assert_eq!(content_calls.get(), 0);
    let error = header_cutover::admit_migration_evidence(
        &evidence,
        &FORWARD,
        |_| {
            Ok::<_, ()>(Some(verified_binding(
                LEGACY_HEADER_MAPPING_REVISION,
                claim_id,
            )))
        },
        |_| Ok::<_, ()>(false),
    )
    .expect_err("matching binding is not sufficient without content verification");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_INTEGRITY_CLAIM_MISMATCH", "integrity")
    );
}

#[test]
fn migration_gate_checks_pins_before_evidence_and_fails_closed_on_verifier_errors() {
    let opaque = [1_u8];
    let evidence = MigrationEvidence {
        claim_id: "claim-a",
        mapping_binding: Some(opaque.as_slice()),
    };
    let binding_calls = std::cell::Cell::new(0);
    let content_calls = std::cell::Cell::new(0);
    for context in [
        ReprojectionContext {
            source_mapping_revision: None,
            ..FORWARD
        },
        ReprojectionContext {
            target_mapping_revision: Some("unsupported"),
            ..FORWARD
        },
    ] {
        let error = header_cutover::admit_migration_evidence(
            &evidence,
            &context,
            |_| {
                binding_calls.set(binding_calls.get() + 1);
                Ok::<_, ()>(Some(verified_binding(
                    LEGACY_HEADER_MAPPING_REVISION,
                    "claim-a",
                )))
            },
            |_| {
                content_calls.set(content_calls.get() + 1);
                Ok::<_, ()>(true)
            },
        )
        .expect_err("invalid external pin");
        assert_eq!(error.stage(), "context");
    }
    assert_eq!((binding_calls.get(), content_calls.get()), (0, 0));

    let empty_claim = MigrationEvidence {
        claim_id: "",
        mapping_binding: Some(opaque.as_slice()),
    };
    let error = header_cutover::admit_migration_evidence(
        &empty_claim,
        &FORWARD,
        |_| Ok::<_, ()>(None),
        |_| Ok::<_, ()>(true),
    )
    .expect_err("empty protected claim");
    assert_eq!(error.code(), "AES_INTEGRITY_CLAIM_REQUIRED");
    let no_binding: MigrationEvidence<'_, [u8]> = MigrationEvidence {
        claim_id: "claim-a",
        mapping_binding: None,
    };
    let error = header_cutover::admit_migration_evidence(
        &no_binding,
        &FORWARD,
        |_| Ok::<_, ()>(None),
        |_| Ok::<_, ()>(true),
    )
    .expect_err("missing binding");
    assert_eq!(error.code(), "AES_INTEGRITY_MAPPING_BINDING_REQUIRED");

    let error = header_cutover::admit_migration_evidence(
        &evidence,
        &FORWARD,
        |_| Err::<Option<VerifiedMappingBinding>, _>(()),
        |_| {
            content_calls.set(content_calls.get() + 1);
            Ok::<_, ()>(true)
        },
    )
    .expect_err("binding verifier error");
    assert_eq!(error.code(), "AES_INTEGRITY_VERIFICATION_FAILED");
    assert_eq!(content_calls.get(), 0);
    let error = header_cutover::admit_migration_evidence(
        &evidence,
        &FORWARD,
        |_| {
            Ok::<_, ()>(Some(verified_binding(
                LEGACY_HEADER_MAPPING_REVISION,
                "claim-a",
            )))
        },
        |_| Err::<bool, _>(()),
    )
    .expect_err("content verifier error");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_INTEGRITY_VERIFICATION_FAILED", "integrity")
    );
}

#[test]
fn staged_writers_release_only_validated_exact_carriers() {
    let records = vec![
        row(&[("header", "$.poem"), ("kind", "ObjectNode")]),
        row(&[("path", "$.poem"), ("kind", "ObjectNode")]),
    ];
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let telex = header_cutover::write_telex_staged(
        &records,
        &REVISED,
        Some(COMPLETE_AES_PROFILE),
        PROJECTION,
        &[],
        &limits,
    )
    .expect("staged Telex");
    assert_eq!(telex.released_bytes, telex.wire.len());
    assert_eq!(
        telex.wire,
        header_cutover::write_telex(
            &records,
            &REVISED,
            Some(COMPLETE_AES_PROFILE),
            PROJECTION,
            &[],
            &limits,
        )
        .expect("pinned Telex")
    );
    assert_eq!(
        header_cutover::read_telex(&telex.wire, &REVISED, &[], &limits)
            .expect("exact Telex readback")
            .stream
            .records,
        records
    );

    let stream = staged_stream(records);
    let film = header_cutover::write_film_staged(
        &stream,
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect("staged Film");
    assert_eq!(film.released_bytes, film.bytes.len());
    assert_eq!(
        film.bytes,
        header_cutover::write_film(
            &stream,
            &REVISED,
            Some(TAGGED_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("pinned Film")
    );
    assert_eq!(
        header_cutover::read_film(
            &film.bytes,
            &REVISED,
            Some(TAGGED_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("exact Film readback")
        .stream,
        stream
    );
}

#[test]
fn staged_writers_discard_late_header_after_complete_provisional_carrier() {
    let records = vec![
        row(&[("path", "$.poem"), ("kind", "ObjectNode")]),
        row(&[("header", "$.poem"), ("kind", "ObjectNode")]),
    ];
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let error = header_cutover::write_telex_staged(
        &records,
        &REVISED,
        Some(COMPLETE_AES_PROFILE),
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("late header Telex");
    assert_eq!((error.code(), error.stage()), ("AES_HEADER_ORDER", "aes"));
    assert!(error.staged_bytes.expect("provisional Telex") > 0);
    assert_eq!(error.released_bytes(), 0);
    assert!(error.discard_staging());

    let error = header_cutover::write_film_staged(
        &staged_stream(records),
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect_err("late header Film");
    assert_eq!((error.code(), error.stage()), ("AES_HEADER_ORDER", "aes"));
    assert!(error.staged_bytes.expect("provisional Film") > 0);
    assert_eq!(error.released_bytes(), 0);
    assert!(error.discard_staging());
}

#[test]
fn staged_writers_reject_bad_pins_and_tight_carrier_limits_before_staging() {
    let records = vec![row(&[("header", "$.poem"), ("kind", "ObjectNode")])];
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let error = header_cutover::write_telex_staged(
        &records,
        &Context::default(),
        None,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("missing Telex pin");
    assert_eq!(error.code(), "AES_COMPAT_CONTEXT_REQUIRED");
    assert_eq!(error.staged_bytes, None);
    assert!(!error.discard_staging());

    let error = header_cutover::write_film_staged(
        &staged_stream(records.clone()),
        &REVISED,
        None,
        &[],
        &film_limits,
        &limits,
    )
    .expect_err("missing Film layout pin");
    assert_eq!(error.code(), "AES_COMPAT_CONTEXT_REQUIRED");
    assert_eq!(error.staged_bytes, None);

    let mut small_telex = limits;
    small_telex.max_input_bytes = 12;
    let error =
        header_cutover::write_telex_staged(&records, &REVISED, None, PROJECTION, &[], &small_telex)
            .expect_err("Telex byte cap");
    assert_eq!(error.code(), "TELEX_LIMIT_EXCEEDED");
    assert_eq!(error.staged_bytes, None);

    let mut small_film = film_limits;
    small_film.max_input_bytes = 12;
    let error = header_cutover::write_film_staged(
        &staged_stream(records),
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &small_film,
        &TelexLimits::default(),
    )
    .expect_err("Film byte cap");
    assert_eq!(error.code(), "FILM_LIMIT_EXCEEDED");
    assert_eq!(error.staged_bytes, None);

    let one_event = TelexLimits {
        max_events: 1,
        ..TelexLimits::default()
    };
    let error = header_cutover::write_film_staged(
        &staged_stream(vec![
            row(&[("header", "$.poem"), ("kind", "ObjectNode")]),
            row(&[("path", "$.poem"), ("kind", "ObjectNode")]),
        ]),
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &FilmLimits::default(),
        &one_event,
    )
    .expect_err("AES event cap before Film staging");
    assert_eq!((error.code(), error.stage()), ("AES_LIMIT_EXCEEDED", "aes"));
    assert_eq!(error.staged_bytes, None);
}

#[test]
fn staged_film_rejects_field_count_before_physical_duplicate_scan() {
    let mut fields = vec![
        ("header".to_owned(), "$.poem".to_owned()),
        ("kind".to_owned(), "ObjectNode".to_owned()),
    ];
    fields.extend((0..128).map(|index| (format!("x.a.b{index}"), "a".to_owned())));
    let record = TelexRecord::new(fields);
    let aes_limits = TelexLimits {
        max_fields_per_event: 2,
        ..TelexLimits::default()
    };
    let film_limits = FilmLimits {
        max_input_bytes: 128,
        max_record_bytes: 32,
        max_field_bytes: 32,
        max_buffered_bytes: 1024,
    };
    let error = header_cutover::write_film_staged(
        &staged_stream(vec![record]),
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &aes_limits,
    )
    .expect_err("field cap before physical scan");
    assert_eq!((error.code(), error.stage()), ("AES_LIMIT_EXCEEDED", "aes"));
    assert_eq!(error.staged_bytes, None);

    let safe = staged_stream(vec![row(&[("header", "$.poem"), ("kind", "ObjectNode")])]);
    assert!(
        header_cutover::write_film_staged(
            &safe,
            &REVISED,
            Some(TAGGED_FILM_LAYOUT_REVISION),
            &[],
            &FilmLimits::default(),
            &aes_limits,
        )
        .is_ok()
    );
}

#[test]
fn pinned_writers_preserve_overlapping_carrier_bytes_and_distinct_native_members() {
    let records = vec![row(&[
        ("header", "$.[\"aeon:mode\"]"),
        ("kind", "StringLiteral"),
        ("value", "strict"),
    ])];
    let stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.into(),
        profile_explicit: false,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records: records.clone(),
    };
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let expected_telex = "telex.aes=1\nprojection=aeon.document.v1\n\nheader=$.[\"aeon:mode\"]\nkind=StringLiteral\nvalue=strict\n";
    let expected_film = hex(
        "4f5f5fff01021061656f6e2e646f63756d656e742e76311901010f242e5b2261656f6e3a6d6f6465225d06737472696374",
    );
    for (context, native) in [
        (&LEGACY, "$.<\"aeon\">.mode"),
        (&REVISED, "$.<\"aeon\">.[\"aeon:mode\"]"),
    ] {
        let telex = header_cutover::write_telex(&records, context, None, PROJECTION, &[], &limits)
            .expect("pinned Telex output");
        assert_eq!(telex, expected_telex);
        let film = header_cutover::write_film(
            &stream,
            context,
            Some(LEGACY_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("pinned Film output");
        assert_eq!(film, expected_film);
        let from_telex = header_cutover::read_telex(&telex, context, &[], &limits)
            .expect("pinned Telex readback");
        let from_film = header_cutover::read_film(
            &film,
            context,
            Some(LEGACY_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("pinned Film readback");
        assert_eq!(from_telex.native_addresses, [native]);
        assert_eq!(from_film.native_addresses, [native]);
        assert_eq!(from_telex.stream.records, records);
        assert_eq!(from_film.stream, stream);
    }
}

#[test]
fn revised_writers_preserve_header_and_body_planes_in_both_carriers() {
    let records = vec![
        row(&[
            ("header", "$.[\"aeon:poem\"]"),
            ("kind", "NumberLiteral"),
            ("value", "1"),
        ]),
        row(&[("path", "$.[\"aeon:poem\"]"), ("kind", "ObjectNode")]),
    ];
    let stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.into(),
        profile_explicit: true,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records: records.clone(),
    };
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let expected_telex = "telex.aes=1\nprofile=aes.complete.v1\nprojection=aeon.document.v1\n\nheader=$.[\"aeon:poem\"]\nkind=NumberLiteral\nvalue=1\n\npath=$.[\"aeon:poem\"]\nkind=ObjectNode\n";
    let expected_film = hex(
        "4f5f5fff01030f6165732e636f6d706c6574652e76311061656f6e2e646f63756d656e742e76311401020f242e5b2261656f6e3a706f656d225d01311200110f242e5b2261656f6e3a706f656d225d",
    );
    let telex = header_cutover::write_telex(
        &records,
        &REVISED,
        Some(COMPLETE_AES_PROFILE),
        PROJECTION,
        &[],
        &limits,
    )
    .expect("revised Telex output");
    let film = header_cutover::write_film(
        &stream,
        &REVISED,
        Some(LEGACY_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect("revised Film output");
    assert_eq!(telex, expected_telex);
    assert_eq!(film, expected_film);
    for native_addresses in [
        header_cutover::read_telex(&telex, &REVISED, &[], &limits)
            .expect("Telex readback")
            .native_addresses,
        header_cutover::read_film(
            &film,
            &REVISED,
            Some(LEGACY_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("Film readback")
        .native_addresses,
    ] {
        assert_eq!(
            native_addresses,
            ["$.<\"aeon\">.[\"aeon:poem\"]", "$.[\"aeon:poem\"]"]
        );
    }
}

#[test]
fn writers_reject_context_invalid_records_layout_and_output_limits() {
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let revised = row(&[("header", "$.poem"), ("kind", "ObjectNode")]);
    let error = header_cutover::write_telex(
        std::slice::from_ref(&revised),
        &Context::default(),
        None,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("missing pin");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_COMPAT_CONTEXT_REQUIRED", "context")
    );
    let error = header_cutover::write_telex(
        std::slice::from_ref(&revised),
        &LEGACY,
        None,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("revised address under legacy mapping");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_INVALID_HEADER_PATH", "aes")
    );
    let invalid_stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.into(),
        profile_explicit: false,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records: vec![revised.clone()],
    };
    let error = header_cutover::write_film(
        &invalid_stream,
        &LEGACY,
        Some(LEGACY_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect_err("revised Film address under legacy mapping");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_INVALID_HEADER_PATH", "aes")
    );
    let mismatched = Context {
        input_mapping_revision: LEGACY.input_mapping_revision,
        route_mapping_revision: REVISED.route_mapping_revision,
        require_document_projection: false,
    };
    let error = header_cutover::write_telex(
        std::slice::from_ref(&revised),
        &mismatched,
        None,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("mismatched pins");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_COMPAT_MAPPING_MISMATCH", "context")
    );

    let tagged = row(&[
        ("header", "$.poem"),
        ("kind", "NodeLiteral"),
        ("tag", "poem"),
    ]);
    let stream = FilmStream {
        profile: COMPLETE_AES_PROFILE.into(),
        profile_explicit: false,
        projection: Some(AEON_DOCUMENT_PROJECTION.into()),
        projection_explicit: true,
        records: vec![tagged],
    };
    let error = header_cutover::write_film(
        &stream,
        &REVISED,
        Some(LEGACY_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect_err("tagged node cannot be encoded in legacy layout");
    assert_eq!((error.code(), error.stage()), ("FILM_INVALID_KIND", "film"));
    let error = header_cutover::write_film(&stream, &REVISED, None, &[], &film_limits, &limits)
        .expect_err("missing layout pin");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_COMPAT_CONTEXT_REQUIRED", "context")
    );
    let tagged_wire = header_cutover::write_film(
        &stream,
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &film_limits,
        &limits,
    )
    .expect("tagged node in tagged layout");
    assert_eq!(
        header_cutover::read_film(
            &tagged_wire,
            &REVISED,
            Some(TAGGED_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect("tagged readback")
        .stream,
        stream
    );

    let tiny_telex = TelexLimits {
        max_input_bytes: 20,
        ..limits
    };
    let error = header_cutover::write_telex(
        std::slice::from_ref(&revised),
        &REVISED,
        None,
        PROJECTION,
        &[],
        &tiny_telex,
    )
    .expect_err("Telex output budget");
    assert_eq!(
        (error.code(), error.stage()),
        ("TELEX_LIMIT_EXCEEDED", "telex")
    );
    let tiny_film = FilmLimits {
        max_input_bytes: 20,
        ..film_limits
    };
    let error = header_cutover::write_film(
        &stream,
        &REVISED,
        Some(TAGGED_FILM_LAYOUT_REVISION),
        &[],
        &tiny_film,
        &limits,
    )
    .expect_err("Film output budget");
    assert_eq!(
        (error.code(), error.stage()),
        ("FILM_LIMIT_EXCEEDED", "film")
    );
}

#[test]
fn telex_writer_counts_escaped_output_bytes_at_the_exact_limit() {
    let records = vec![row(&[
        ("header", "$.poem"),
        ("kind", "StringLiteral"),
        ("value", "🔥\n\\\u{001f}\u{007f}"),
    ])];
    let limits = TelexLimits::default();
    let wire = header_cutover::write_telex(&records, &REVISED, None, PROJECTION, &[], &limits)
        .expect("unrestricted canonical Telex");
    let exact = TelexLimits {
        max_input_bytes: wire.len(),
        ..limits
    };
    assert_eq!(
        header_cutover::write_telex(&records, &REVISED, None, PROJECTION, &[], &exact)
            .expect("exact output budget"),
        wire
    );
    let short = TelexLimits {
        max_input_bytes: wire.len() - 1,
        ..limits
    };
    let error = header_cutover::write_telex(&records, &REVISED, None, PROJECTION, &[], &short)
        .expect_err("one byte short");
    assert_eq!(
        (error.code(), error.stage()),
        ("TELEX_LIMIT_EXCEEDED", "telex")
    );
}

#[test]
fn reprojects_root_node_tags_and_preserves_descendants_and_body_in_both_directions() {
    let legacy = vec![
        row(&[
            ("header", "$.[\"aeon:extra\"]"),
            ("kind", "NodeLiteral"),
            ("tag", "aeon:extra"),
        ]),
        row(&[
            ("header", "$.[\"aeon:extra\"][0]"),
            ("kind", "NodeLiteral"),
            ("tag", "indexed"),
        ]),
        row(&[
            ("header", "$.[\"aeon:aeon:extra\"]"),
            ("kind", "NodeLiteral"),
            ("tag", "aeon:aeon:extra"),
        ]),
        row(&[("header", "$.[\"aeon:container\"]"), ("kind", "ObjectNode")]),
        row(&[
            ("header", "$.[\"aeon:container\"].child"),
            ("kind", "NodeLiteral"),
            ("tag", "child"),
        ]),
        row(&[
            ("path", "$.extra"),
            ("kind", "NodeLiteral"),
            ("tag", "extra"),
        ]),
    ];
    let limits = TelexLimits::default();
    let revised = header_cutover::reproject_records(
        &legacy,
        &FORWARD,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    )
    .expect("legacy to revised");
    assert_eq!(revised[0].get("header"), Some("$.extra"));
    assert_eq!(revised[0].get("tag"), Some("extra"));
    assert_eq!(revised[1].get("header"), Some("$.extra[0]"));
    assert_eq!(revised[1].get("tag"), Some("indexed"));
    assert_eq!(revised[2].get("header"), Some("$.[\"aeon:extra\"]"));
    assert_eq!(revised[2].get("tag"), Some("aeon:extra"));
    assert_eq!(revised[4].get("tag"), Some("child"));
    assert_eq!(revised[5], legacy[5]);
    assert_eq!(
        header_cutover::reproject_records(
            &revised,
            &REVERSE,
            COMPLETE_AES_PROFILE,
            PROJECTION,
            &[],
            &limits,
        )
        .expect("revised to legacy"),
        legacy
    );
}

#[test]
fn reprojection_rejects_missing_pins_bad_source_and_unrepresentable_target() {
    let limits = TelexLimits::default();
    let empty = row(&[
        ("header", "$.[\"\"]"),
        ("kind", "NumberLiteral"),
        ("value", "1"),
    ]);
    let missing = ReprojectionContext {
        target_mapping_revision: None,
        ..REVERSE
    };
    let error = header_cutover::reproject_records(
        std::slice::from_ref(&empty),
        &missing,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("missing target pin");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_COMPAT_CONTEXT_REQUIRED", "context")
    );
    let error = header_cutover::reproject_records(
        std::slice::from_ref(&empty),
        &REVERSE,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("empty first member cannot be prefixed");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_COMPAT_UNREPRESENTABLE", "reprojection")
    );

    let stale = row(&[
        ("header", "$.[\"aeon:extra\"]"),
        ("kind", "NodeLiteral"),
        ("tag", "extra"),
    ]);
    let error = header_cutover::reproject_records(
        &[stale],
        &FORWARD,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("source tag must be valid before conversion");
    assert_eq!((error.code(), error.stage()), ("AES_INVALID_TAG", "aes"));
}

#[test]
fn reprojection_rechecks_target_path_limits_after_prefix_growth() {
    let limits = TelexLimits {
        max_path_characters: 5,
        ..TelexLimits::default()
    };
    let revised = row(&[("header", "$.x"), ("kind", "ObjectNode")]);
    let error = header_cutover::reproject_records(
        &[revised],
        &REVERSE,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    )
    .expect_err("expanded legacy prefix exceeds the target limit");
    assert_eq!(
        (error.code(), error.stage()),
        ("AES_LIMIT_EXCEEDED", "reprojection")
    );
}

#[test]
fn rejects_untrusted_mapping_and_layout_before_parsing_carrier_bytes() {
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    for (context, code) in [
        (Context::default(), "AES_COMPAT_CONTEXT_REQUIRED"),
        (
            Context {
                input_mapping_revision: None,
                ..REVISED
            },
            "AES_COMPAT_CONTEXT_REQUIRED",
        ),
        (
            Context {
                route_mapping_revision: None,
                ..REVISED
            },
            "AES_COMPAT_CONTEXT_REQUIRED",
        ),
        (
            Context {
                input_mapping_revision: Some("unknown"),
                ..REVISED
            },
            "AES_COMPAT_UNSUPPORTED_CONTRACT",
        ),
        (
            Context {
                route_mapping_revision: Some("unknown"),
                ..REVISED
            },
            "AES_COMPAT_UNSUPPORTED_CONTRACT",
        ),
        (
            Context {
                input_mapping_revision: LEGACY.input_mapping_revision,
                ..REVISED
            },
            "AES_COMPAT_MAPPING_MISMATCH",
        ),
        (
            Context {
                input_mapping_revision: REVISED.input_mapping_revision,
                ..LEGACY
            },
            "AES_COMPAT_MAPPING_MISMATCH",
        ),
    ] {
        let telex = header_cutover::read_telex("bad preamble", &context, &[], &limits)
            .expect_err("context failure");
        let film = header_cutover::read_film(
            &[0],
            &context,
            Some(TAGGED_FILM_LAYOUT_REVISION),
            &[],
            &film_limits,
            &limits,
        )
        .expect_err("context failure");
        assert_eq!((telex.code(), telex.stage()), (code, "context"));
        assert_eq!((film.code(), film.stage()), (code, "context"));
    }
    for (layout, code) in [
        (None, "AES_COMPAT_CONTEXT_REQUIRED"),
        (Some("unknown"), "AES_COMPAT_UNSUPPORTED_CONTRACT"),
    ] {
        let error = header_cutover::read_film(&[0], &REVISED, layout, &[], &film_limits, &limits)
            .expect_err("layout pin failure");
        assert_eq!((error.code(), error.stage()), (code, "context"));
    }
}

#[test]
fn identical_wire_bytes_have_the_selected_native_meaning_in_each_carrier() {
    let limits = TelexLimits::default();
    let film_limits = FilmLimits::default();
    let wire = telex("header=$.[\"aeon:mode\"]\nkind=StringLiteral\nvalue=strict");
    let bytes = hex(OVERLAP_FILM);
    for (context, address) in [
        (&LEGACY, "$.<\"aeon\">.mode"),
        (&REVISED, "$.<\"aeon\">.[\"aeon:mode\"]"),
    ] {
        let text = header_cutover::read_telex(&wire, context, &[], &limits).expect("pinned Telex");
        assert_eq!(text.native_addresses, [address]);
        for layout in [LEGACY_FILM_LAYOUT_REVISION, TAGGED_FILM_LAYOUT_REVISION] {
            let film = header_cutover::read_film(
                &bytes,
                context,
                Some(layout),
                &[],
                &film_limits,
                &limits,
            )
            .expect("pinned Film");
            assert_eq!(film.native_addresses, [address]);
            assert_eq!(film.stream.records, text.stream.records);
        }
    }

    assert!(validate_telex(&wire, &[]).expect("stable Telex").valid);
    assert_eq!(
        decode_film(&bytes, &[]).expect("stable Film").records[0].get("header"),
        Some("$.[\"aeon:mode\"]")
    );
}

#[test]
fn revised_keys_are_canonical_and_header_identity_is_distinct_from_body() {
    let limits = TelexLimits::default();
    let wire = telex(concat!(
        "header=$.poem\nkind=ObjectNode\n\n",
        "header=$.poem.[\"𐐀:key\"]\nkind=StringLiteral\nvalue=header\n\n",
        "header=$.[\"\"]\nkind=NumberLiteral\nvalue=1\n\n",
        "path=$.poem\nkind=NumberLiteral\nvalue=2"
    ));
    let read = header_cutover::read_telex(&wire, &REVISED, &[], &limits).expect("revised headers");
    assert_eq!(
        read.native_addresses,
        [
            "$.<\"aeon\">.poem",
            "$.<\"aeon\">.poem.[\"𐐀:key\"]",
            "$.<\"aeon\">.[\"\"]",
            "$.poem",
        ]
    );
    assert!(validate_telex(&wire, &[]).expect("Telex syntax").valid);
    for header in [
        "$",
        "$[0]",
        "$.@.poem",
        "$.<\"aeon\">.poem",
        "$.[\"poem\"]",
        r#"$.["\ud800"]"#,
    ] {
        let error = logical(
            &[row(&[("header", header), ("kind", "ObjectNode")])],
            COMPLETE_AES_PROFILE,
        )
        .expect_err("invalid canonical header");
        assert_eq!(error.code(), "AES_INVALID_HEADER_PATH");
    }
}

#[test]
fn validates_header_ancestry_and_order_with_partial_body_and_resolves_only_body_references() {
    let parent = row(&[("header", "$.poem"), ("kind", "ObjectNode")]);
    let body = row(&[("path", "$.poem"), ("kind", "ObjectNode")]);
    let child = row(&[
        ("header", "$.poem.protocol"),
        ("kind", "StringLiteral"),
        ("value", "poem.v1"),
    ]);
    logical(&[parent.clone(), child.clone()], PARTIAL_AES_PROFILE).expect("complete header");
    assert_eq!(
        logical(&[child, body.clone()], PARTIAL_AES_PROFILE)
            .expect_err("wrong plane")
            .code(),
        "AES_MISSING_PARENT"
    );
    assert_eq!(
        logical(&[body.clone(), parent.clone()], PARTIAL_AES_PROFILE)
            .expect_err("late header")
            .code(),
        "AES_HEADER_ORDER"
    );
    assert_eq!(
        logical(&[parent.clone(), parent.clone()], PARTIAL_AES_PROFILE)
            .expect_err("duplicate")
            .code(),
        "AES_DUPLICATE_PATH"
    );
    let reference = row(&[
        ("path", "$.ref"),
        ("kind", "CloneReference"),
        ("value", "$.poem"),
    ]);
    assert_eq!(
        logical(&[parent.clone(), reference], COMPLETE_AES_PROFILE)
            .expect_err("header is not a body target")
            .code(),
        "AES_MISSING_REFERENCE_TARGET"
    );
    let limits = TelexLimits::default();
    header_cutover::validate_records(
        std::slice::from_ref(&body),
        &REVISED,
        COMPLETE_AES_PROFILE,
        None,
        &[],
        &limits,
    )
    .expect("body-only route");
    let required = Context {
        require_document_projection: true,
        ..REVISED
    };
    for (record, context) in [(parent, REVISED), (body, required)] {
        assert_eq!(
            header_cutover::validate_records(
                &[record],
                &context,
                COMPLETE_AES_PROFILE,
                None,
                &[],
                &limits
            )
            .expect_err("projection required")
            .code(),
            "AES_HEADER_REQUIRES_PROJECTION"
        );
    }
}

#[test]
fn independent_film_tables_only_accept_their_archived_node_payloads() {
    let film_limits = FilmLimits::default();
    let limits = TelexLimits::default();
    let old = hex("4f5f5fff01010e6165732e7061727469616c2e763109001406242e6e6f6465");
    let tagged = hex("4f5f5fff01000c001905242e74616703746167");
    for (bytes, correct, wrong, tag) in [
        (
            &old,
            LEGACY_FILM_LAYOUT_REVISION,
            TAGGED_FILM_LAYOUT_REVISION,
            None,
        ),
        (
            &tagged,
            TAGGED_FILM_LAYOUT_REVISION,
            LEGACY_FILM_LAYOUT_REVISION,
            Some("tag"),
        ),
    ] {
        let view = header_cutover::inspect_film_layout(bytes, Some(correct), &film_limits, &limits)
            .expect("expected physical form");
        assert_eq!(view.records[0].kind, "NodeLiteral");
        assert_eq!(view.records[0].tag, tag);
        assert_eq!(
            header_cutover::inspect_film_layout(bytes, Some(wrong), &film_limits, &limits)
                .expect_err("wrong kind table")
                .code(),
            "FILM_INVALID_KIND"
        );
    }
}

#[test]
fn preserves_film_aes_diagnostics_and_independent_byte_limits() {
    let malformed = hex(concat!(
        "4f5f5fff01010e6165732e7061727469616c2e76316b1e020a242e6974656d735b305d19046c697374",
        "02000603696e7400000201330201012e020231300962696e64696e672d300234320123456789abcdef",
        "0123456789abcdef0123456789abcdef0123456789abcdef0a140e782e6578616d706c652e6e6f746505636166c3a9"
    ));
    let limits = TelexLimits {
        max_generic_arguments: 2,
        max_clarifier_values: 2,
        ..TelexLimits::default()
    };
    let film_limits = FilmLimits::default();
    let layout = Some(TAGGED_FILM_LAYOUT_REVISION);
    let reject = header_cutover::read_film(
        &malformed,
        &REVISED,
        layout,
        &["x.example.note"],
        &film_limits,
        &limits,
    )
    .expect_err("numeric generic is provisional only");
    assert_eq!((reject.code(), reject.stage()), ("FILM_AES_INVALID", "aes"));
    let ReadError::Film(error) = reject else {
        panic!("expected Film diagnostic wrapper")
    };
    assert_eq!(error.diagnostics[0].code, "AES_INVALID_DATATYPE");
    let capped = FilmLimits {
        max_input_bytes: malformed.len() - 1,
        ..film_limits
    };
    assert_eq!(
        header_cutover::read_film(&malformed, &REVISED, layout, &[], &capped, &limits)
            .expect_err("bytes exceed Film input cap")
            .code(),
        "FILM_LIMIT_EXCEEDED"
    );
}

#[test]
fn enforces_tag_identity_event_count_and_datatype_guards() {
    let stale = row(&[
        ("header", "$.extra"),
        ("kind", "NodeLiteral"),
        ("tag", "aeon:extra"),
    ]);
    assert_eq!(
        logical(&[stale], COMPLETE_AES_PROFILE)
            .expect_err("stale tag")
            .code(),
        "AES_INVALID_TAG"
    );

    let max_one_event = TelexLimits {
        max_events: 1,
        ..TelexLimits::default()
    };
    let error = header_cutover::validate_records(
        &[row(&[]), row(&[])],
        &REVISED,
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &max_one_event,
    )
    .expect_err("event limit");
    let ReadError::Aes(items) = error else {
        panic!("expected an AES diagnostic")
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].code, "AES_LIMIT_EXCEEDED");

    let leaf = DatatypeDescriptor {
        datatype: "int".into(),
        generics: Vec::new(),
        clarifiers: vec![DatatypeClarifier {
            kind: ClarifierKind::StringLiteral,
            value: "long".into(),
        }],
    };
    let build = |count| {
        TelexRecord::with_datatype(
            row(&[("header", "$.poem"), ("kind", "ObjectNode")])
                .fields()
                .to_vec(),
            DatatypeDescriptor {
                datatype: "list".into(),
                generics: vec![GenericArgument::Datatype(leaf.clone()); count],
                clarifiers: Vec::new(),
            },
        )
    };
    let limits = TelexLimits {
        max_generic_arguments: 1,
        max_string_codepoints: 2,
        ..TelexLimits::default()
    };
    let validate = |record| {
        header_cutover::validate_records(
            &[record],
            &REVISED,
            COMPLETE_AES_PROFILE,
            PROJECTION,
            &[],
            &limits,
        )
        .expect_err("expected configured limit")
    };
    let ReadError::Aes(items) = validate(build(2)) else {
        panic!("expected datatype diagnostics")
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].code, "AES_DATATYPE_LIMIT");
    assert_eq!(validate(build(1)).code(), "AES_LIMIT_EXCEEDED");

    let default = aes_telex::validate_telex_records_with_projection_and_limits(
        &[TelexRecord::with_datatype(
            row(&[("header", r#"$.["aeon:poem"]"#), ("kind", "ObjectNode")])
                .fields()
                .to_vec(),
            build(2).datatype().expect("test datatype").clone(),
        )],
        COMPLETE_AES_PROFILE,
        PROJECTION,
        &[],
        &limits,
    );
    assert_eq!(
        default
            .diagnostics
            .iter()
            .map(|item| item.code)
            .collect::<Vec<_>>(),
        ["AES_DATATYPE_LIMIT"],
    );
}

#[test]
fn logical_input_rejects_duplicate_fields_and_untyped_datatype_components() {
    for (field, extra, code) in [
        ("header", "$[0]", "AES_INVALID_EVENT"),
        ("kind", "UnknownKind", "AES_INVALID_EVENT"),
        ("generics", "junk", "AES_DATATYPE_COMPONENTS"),
        ("clarifiers", "junk", "AES_DATATYPE_COMPONENTS"),
    ] {
        let record = row(&[("header", "$.poem"), ("kind", "ObjectNode"), (field, extra)]);
        let error = logical(&[record], COMPLETE_AES_PROFILE).expect_err("malformed caller record");
        assert_eq!(error.code(), code);
        let ReadError::Aes(items) = error else {
            panic!("expected AES diagnostic")
        };
        assert_eq!(items[0].field.as_deref(), Some(field));
    }
    for field in ["generics", "clarifiers"] {
        let dropped = row(&[
            ("header", "$.poem"),
            ("kind", "NumberLiteral"),
            ("value", "1"),
            ("datatype", "int"),
            (field, "junk"),
        ]);
        assert_eq!(
            logical(&[dropped], COMPLETE_AES_PROFILE)
                .expect_err("untyped component")
                .code(),
            "AES_DATATYPE_COMPONENTS"
        );
    }
    let record = row(&[
        ("header", "$.poem"),
        ("kind", "ObjectNode"),
        ("datatype", "object"),
    ]);
    logical(std::slice::from_ref(&record), COMPLETE_AES_PROFILE).expect("typed empty descriptor");
    let narrow = TelexLimits {
        max_fields_per_event: 2,
        ..TelexLimits::default()
    };
    assert_eq!(
        header_cutover::validate_records(
            &[record],
            &REVISED,
            COMPLETE_AES_PROFILE,
            PROJECTION,
            &[],
            &narrow,
        )
        .expect_err("native field cap")
        .code(),
        "AES_LIMIT_EXCEEDED"
    );
}
