//! Exercise one explicit v2 event, carrier or structural integrity operation.
#[path = "support/streams.rs"]
mod streams;
use aes_telex::{
    film::{self, FilmStream},
    v2::{self, Carrier, Events, Nodes},
    *,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use streams::*;

fn read(lane: &str, f: &Value, nodes: Nodes) -> Result<FilmStream> {
    let limits = TelexLimits::default();
    if lane == "events" {
        return Events::import(from_json(&f["stream"])?, nodes, &limits)
            .map(Events::export)
            .map_err(|e| e.code());
    }
    let data = bytes(&f["bytes_hex"]);
    if f["version"] == 1 {
        if lane == "film" {
            return film::decode_film(&data, &[]).map_err(|e| e.code);
        }
        let text = std::str::from_utf8(&data).map_err(|_| "TELEX_INVALID_UTF8")?;
        let result = validate_telex(text, &[]).map_err(|e| e.code)?;
        if let Some(err) = result.diagnostics.first() {
            return Err(err.code);
        }
        let doc = parse_telex(text).map_err(|e| e.code)?;
        return Ok(doc.into());
    }
    let carrier = if lane == "telex" {
        Carrier::Telex
    } else {
        Carrier::Film
    };
    let mut reader = v2::Reader::new(carrier, nodes, Default::default(), limits);
    for chunk in data.chunks(3) {
        reader.push(chunk).map_err(|e| e.code())?;
    }
    reader.finish().map_err(|e| e.code())
}
fn write(lane: &str, s: FilmStream, nodes: Nodes, old: bool) -> Result<Value> {
    let limits = TelexLimits::default();
    if old {
        let data = if lane == "film" {
            film::encode_film(&s, &[]).map_err(|_| "unsupported-kind")?
        } else {
            encode_telex_with_projection(
                &s.records,
                s.profile_explicit.then_some(&s.profile),
                s.projection.as_deref(),
            )
            .map_err(|_| "unsupported-kind")?
            .into_bytes()
        };
        return Ok(json!({"bytes_hex":hex(&data)}));
    }
    let data = match lane {
        "events" => {
            return Ok(
                json!({"stream":to_json(&Events::import(s,nodes,&limits).map_err(|e|e.code())?.export())}),
            );
        }
        "telex" => v2::write_telex(&s, nodes, &limits)
            .map_err(|e| e.code())?
            .into_bytes(),
        "film" => v2::write_film(&s, nodes, &Default::default(), &limits).map_err(|e| e.code())?,
        _ => return Err("lane"),
    };
    Ok(json!({"bytes_hex":hex(&data)}))
}

fn telex_limits(f: &Value) -> Result<TelexLimits> {
    carrier_limits(f, None)
}

fn carrier_limits(f: &Value, mut physical: Option<&mut film::FilmLimits>) -> Result<TelexLimits> {
    let mut limits = TelexLimits::default();
    if let Some(options) = f.get("limits") {
        for (name, value) in options.as_object().ok_or("limits")? {
            let limit = usize::try_from(value.as_u64().ok_or("limits")?).map_err(|_| "limits")?;
            match name.as_str() {
                "max_input_bytes" => {
                    limits.max_input_bytes = limit;
                    if let Some(film) = &mut physical {
                        film.max_input_bytes = limit;
                    }
                }
                "max_record_bytes" => physical.as_mut().ok_or("limits")?.max_record_bytes = limit,
                "max_field_bytes" => physical.as_mut().ok_or("limits")?.max_field_bytes = limit,
                "max_buffered_bytes" => {
                    physical.as_mut().ok_or("limits")?.max_buffered_bytes = limit
                }
                "max_line_bytes" => limits.max_line_bytes = limit,
                "max_events" => limits.max_events = limit,
                "max_fields_per_event" => limits.max_fields_per_event = limit,
                "max_decoded_payload_bytes" => limits.max_decoded_payload_bytes = limit,
                "max_path_depth" => limits.max_path_depth = limit,
                "max_path_characters" => limits.max_path_characters = limit,
                "max_attribute_depth" => limits.max_attribute_depth = limit,
                "max_value_nesting_depth" => limits.max_value_nesting_depth = limit,
                "max_string_codepoints" => limits.max_string_codepoints = limit,
                "max_key_segment_codepoints" => limits.max_key_segment_codepoints = limit,
                "max_list_items" => limits.max_list_items = limit,
                "max_tuple_items" => limits.max_tuple_items = limit,
                "max_generic_depth" => limits.max_generic_depth = limit,
                "max_generic_arguments" => limits.max_generic_arguments = limit,
                "max_clarifier_values" => limits.max_clarifier_values = limit,
                "max_datatype_components" => limits.max_datatype_components = limit,
                _ => return Err("limits"),
            }
        }
    }
    Ok(limits)
}

fn event_diagnostics(f: &Value, nodes: Nodes, limits: &TelexLimits) -> Result<Value> {
    let mut codes = Vec::new();
    let input = &f["stream"];
    let stream = collect_stream(input, limits.max_events, &mut codes)?;
    Ok(portable_report(
        input,
        &stream,
        codes,
        nodes,
        &registered_fields(f)?,
        limits,
    ))
}

fn portable_report(
    input: &Value,
    stream: &FilmStream,
    codes: Vec<&'static str>,
    nodes: Nodes,
    registered: &[&str],
    limits: &TelexLimits,
) -> Value {
    if codes == ["AES_LIMIT_EXCEEDED"] {
        return json!({"valid":false,"profile":stream.profile,"diagnostic_codes":codes});
    }
    let mut result = v2::validate_records(
        &stream.records,
        &stream.profile,
        stream.projection.as_deref(),
        nodes,
        registered,
        limits,
    );
    if !codes.is_empty() {
        // Suppress only conversion artifacts for non-string scalars.
        // Presence, ordering and independent validation still apply.
        let rows: Vec<_> = input["events"]
            .as_array()
            .expect("checked events")
            .iter()
            .filter_map(Value::as_object)
            .collect();
        result.diagnostics.retain(|diagnostic| {
            let Some(row) = diagnostic.record.and_then(|i| rows.get(i)) else {
                return true;
            };
            match diagnostic.code {
                "AES_INVALID_PATH" => row.get("path").is_none_or(Value::is_string),
                "AES_INVALID_HEADER_PATH" => row.get("header").is_none_or(Value::is_string),
                "AES_INVALID_SPAN" => row.get("span").is_none_or(Value::is_string),
                "AES_MISSING_FIELD" => !row.contains_key("kind"),
                "AES_MISSING_VALUE" => !row.contains_key("value"),
                "AES_INVALID_TAG" => row.get("tag").is_none_or(Value::is_string),
                "AES_SPAN_REQUIRES_ORIGIN" => !row.contains_key("origin"),
                _ => true,
            }
        });
    }
    diagnostic_report(result, codes)
}

fn registered_fields(f: &Value) -> Result<Vec<&str>> {
    match f.get("registered_fields") {
        None => Ok(vec![]),
        Some(fields) => fields
            .as_array()
            .ok_or("registered_fields")?
            .iter()
            .map(|v| v.as_str().ok_or("registered_fields"))
            .collect(),
    }
}

fn diagnostic_report(result: ValidationResult, mut codes: Vec<&'static str>) -> Value {
    codes.extend(result.diagnostics.iter().map(|d| d.code));
    codes.sort_unstable();
    json!({"valid":codes.is_empty(),"profile":result.profile,"diagnostic_codes":codes})
}

fn node_mapping(f: &Value) -> Nodes {
    if f["nodes"] == "tagged" {
        Nodes::Tagged
    } else {
        Nodes::Indexed
    }
}

fn telex_observation(op: &str, f: &Value) -> std::result::Result<Value, v2::Error> {
    if f.get("version").is_some_and(|v| v != 2) {
        return Err(v2::Error::Input("TELEX_INVALID_PREAMBLE"));
    }
    let text = f["telex"].as_str().ok_or(v2::Error::Input("telex"))?;
    let limits = telex_limits(f).map_err(v2::Error::Input)?;
    let nodes = node_mapping(f);
    let fields = registered_fields(f).map_err(v2::Error::Input)?;
    match op {
        "parse" => {
            let doc = v2::parse_telex(text, &limits).map_err(v2::Error::Telex)?;
            let version = doc.version.clone();
            let canonical = doc.canonical;
            Ok(json!({"version":version, "canonical":canonical, "stream":to_json(&doc.into())}))
        }
        "canonicalize" => {
            let telex = v2::canonicalize_telex(text, nodes, &fields, &limits)?;
            Ok(json!({"telex":telex}))
        }
        "diagnostics" => {
            let result =
                v2::validate_telex(text, nodes, &fields, &limits).map_err(v2::Error::Telex)?;
            Ok(diagnostic_report(result, Vec::new()))
        }
        _ => Err(v2::Error::Input("operation")),
    }
}

fn film_observation(op: &str, f: &Value) -> std::result::Result<Value, Value> {
    let error = |e| film_diagnostic(e, f["locate"] == true);
    let input_error = |code| error(v2::Error::Input(code));
    if f.get("version").is_some_and(|v| v != 2) {
        return Err(input_error("FILM_INVALID_PREAMBLE"));
    }
    let nodes = node_mapping(f);
    let fields = registered_fields(f).map_err(input_error)?;
    let mut physical = film::FilmLimits::default();
    let limits = carrier_limits(f, Some(&mut physical)).map_err(input_error)?;
    let decode = |wire: &[u8]| {
        v2::read_film_with_fields(wire, nodes, &fields, &physical, &limits).map_err(error)
    };
    let encode = |stream: &FilmStream| {
        v2::write_film_with_fields(stream, nodes, &fields, &physical, &limits).map_err(error)
    };
    match op {
        "decode" | "reencode" => {
            let stream = decode(&bytes(&f["bytes_hex"]))?;
            let canonical_hex = hex(&encode(&stream)?);
            let mut result = json!({"canonical_hex":canonical_hex});
            if op == "decode" {
                result["stream"] = to_json(&stream);
            }
            Ok(result)
        }
        "encode" => {
            let input = &f["stream"];
            let mut codes = Vec::new();
            let stream =
                collect_stream(input, limits.max_events, &mut codes).map_err(input_error)?;
            if !codes.is_empty() {
                let report = portable_report(input, &stream, codes, nodes, &fields, &limits);
                return Err(
                    json!({"stage":"aes","code":"FILM_AES_INVALID","diagnostic_codes":report["diagnostic_codes"]}),
                );
            }
            Ok(json!({"bytes_hex":hex(&encode(&stream)?)}))
        }
        "transcode" => {
            let text = f["telex"].as_str().ok_or_else(|| input_error("telex"))?;
            let parsed = v2::parse_telex(text, &limits).map_err(|e| error(v2::Error::Telex(e)))?;
            let wire = encode(&parsed.into())?;
            let stream = decode(&wire)?;
            let telex =
                v2::write_telex_with_fields(&stream, nodes, &fields, &limits).map_err(error)?;
            Ok(json!({"bytes_hex":hex(&wire),"telex":telex}))
        }
        _ => Err(input_error("operation")),
    }
}

fn film_diagnostic(error: v2::Error, locate: bool) -> Value {
    let aes = |mut codes: Vec<&str>| {
        codes.sort_unstable();
        json!({"stage":"aes","code":"FILM_AES_INVALID","diagnostic_codes":codes})
    };
    match error {
        v2::Error::Film(e) if e.diagnostics.is_empty() => {
            let mut result = json!({"stage":"film","code":e.code});
            if locate {
                result["offset"] = json!(e.offset);
                result["component"] = json!(e.component);
            }
            result
        }
        v2::Error::Film(e) => aes(e.diagnostics.iter().map(|d| d.code).collect()),
        v2::Error::Aes(diagnostics) => aes(diagnostics.iter().map(|d| d.code).collect()),
        v2::Error::Input(code) if code.starts_with("AES_") => aes(vec![code]),
        other => json!({"stage":"film","code":other.code()}),
    }
}

fn observe(lane: &str, op: &str, f: &Value) -> std::result::Result<Value, Value> {
    if lane == "film" && matches!(op, "decode" | "encode" | "reencode" | "transcode") {
        return film_observation(op, f);
    }
    if lane == "telex" && matches!(op, "parse" | "canonicalize" | "diagnostics") {
        return telex_observation(op, f).map_err(|error| {
            let mut diagnostic = json!({"code":error.code()});
            if matches!(op, "parse" | "canonicalize") {
                diagnostic["line"] = match error {
                    v2::Error::Telex(e) => json!(e.line),
                    _ => Value::Null,
                };
            }
            diagnostic
        });
    }
    run(lane, op, f).map_err(|code| json!({"code":code}))
}

fn run(lane: &str, op: &str, f: &Value) -> Result<Value> {
    let nodes = node_mapping(f);
    match op {
        "diagnostics" if lane == "events" => event_diagnostics(f, nodes, &telex_limits(f)?),
        "aes" => {
            let s = from_json(&f["stream"])?;
            v2::validate(&s, nodes, &Default::default()).map_err(|e| e.code())?;
            let text = |k: &str| f[k].as_str().expect("identifier");
            let mut opts =
                AesIntegrityOptions::new(text("ordering"), text("scope"), text("provenance"));
            opts.profile = s.profile;
            opts.projection = s.projection;
            opts.digest = text("digest").to_owned();
            let data = v2::integrity(&s.records, &opts, &Default::default(), nodes)
                .map_err(|e| e.code)?
                .bytes;
            Ok(json!({"inputs_hex":[hex(&data)],"sha256":hex(&Sha256::digest(&data))}))
        }
        "validate" | "read" => Ok(json!({"stream":to_json(&read(lane,f,nodes)?)})),
        "write" => write(lane, from_json(&f["stream"])?, nodes, f["version"] == 1),
        "cycle" => {
            let mut wire = f.clone();
            let mut passes = vec![];
            for _ in 0..2 {
                let s = read(lane, &wire, nodes)?;
                let stream = to_json(&s);
                wire = write(lane, s, nodes, false)?;
                passes.push(json!({"stream":stream,"wire":wire}));
            }
            Ok(json!({"passes":passes}))
        }
        _ => Err("operation"),
    }
}
fn main() {
    let req: Value = serde_json::from_reader(std::io::stdin()).expect("request");
    assert_eq!(req["protocol"], "cts.protocol.v2");
    let f = &req["fixture"];
    let op = req["operation"].as_str().expect("operation");
    let result = observe(req["lane"].as_str().expect("lane"), op, f);
    let errors: Vec<_> = result.as_ref().err().cloned().into_iter().collect();
    let body = match op {
        "validate" => json!({"original":f["stream"]["events"][0],"emitted":[]}),
        "aes" => result.unwrap_or_else(|_| json!({"inputs_hex":[]})),
        _ => result.unwrap_or(Value::Null),
    };
    println!(
        "{}",
        json!({"protocol":req["protocol"],"case_id":req["case_id"],"capability":req["capability"],"ok":errors.is_empty(),"errors":errors,"warnings":[],"result":body})
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_scalars_still_select_planes_and_require_provenance() {
        for (path, header) in [(json!("$.a"), json!(42)), (json!(42), json!("$.b"))] {
            let f = json!({"stream":{"events":[
                {"path":path,"kind":"ObjectNode","span":false},
                {"header":header,"kind":"ListNode"}
            ]}});
            let expected = json!([
                "AES_HEADER_ORDER",
                "AES_HEADER_REQUIRES_PROJECTION",
                "AES_INVALID_PAYLOAD",
                "AES_INVALID_PAYLOAD",
                "AES_SPAN_REQUIRES_ORIGIN"
            ]);
            assert_eq!(
                observe("events", "diagnostics", &f).expect("report")["diagnostic_codes"],
                expected
            );
            assert_eq!(
                observe("film", "encode", &f).expect_err("invalid")["diagnostic_codes"],
                expected
            );
        }
    }

    #[test]
    fn malformed_address_does_not_create_a_parent_or_a_duplicate() {
        for second in ["$.a.b", "$.a"] {
            let f = json!({"nodes":"tagged","stream":{"events":[
                {"path":"$.a","header":42,"kind":"ObjectNode"},
                {"path":second,"kind":"ListNode","tag":12,"value":null,"x.example.bad":false}
            ]}});
            let mut codes = vec!["AES_INVALID_PAYLOAD"; 4];
            codes.extend([
                "AES_MULTIPLE_ADDRESSES",
                "AES_UNKNOWN_FIELD",
                "AES_UNEXPECTED_TAG",
                "AES_UNEXPECTED_VALUE",
            ]);
            if second == "$.a.b" {
                codes.push("AES_MISSING_PARENT");
            }
            codes.sort_unstable();
            assert_eq!(
                observe("events", "diagnostics", &f).expect("report")["diagnostic_codes"],
                json!(codes)
            );
            assert_eq!(
                observe("film", "encode", &f).expect_err("rejected")["diagnostic_codes"],
                json!(codes)
            );
        }
    }

    #[test]
    fn malformed_fields_preserve_other_event_diagnostics_and_parents() {
        let f = json!({"nodes":"tagged","stream":{"events":[
            {"path":"$.a","kind":"ObjectNode","identity":123,"origin":3},
            {"path":"$.a.b","kind":"NodeLiteral","identity":false}
        ]}});
        let codes = json!([
            "AES_INVALID_PAYLOAD",
            "AES_INVALID_PAYLOAD",
            "AES_INVALID_PAYLOAD",
            "AES_INVALID_TAG"
        ]);
        let report = observe("events", "diagnostics", &f).expect("diagnostics");
        assert_eq!(report["diagnostic_codes"], codes);
        assert_eq!(
            observe("film", "encode", &f).expect_err("invalid events")["diagnostic_codes"],
            codes
        );
        let bad =
            json!({"stream":{"events":[{"path":"$.x","kind":"StringLiteral","value":false}]}});
        assert_eq!(
            observe("events", "diagnostics", &bad).expect("diagnostics")["diagnostic_codes"],
            json!(["AES_INVALID_PAYLOAD"])
        );
    }

    #[test]
    fn film_rejects_malformed_explicit_profile() {
        let mut f = json!({"stream":{"events":[],"context":{}}});
        let implicit = observe("film", "encode", &f).expect("implicit");
        f["stream"]["context"]["profile"] = json!(COMPLETE_AES_PROFILE);
        assert_ne!(implicit, observe("film", "encode", &f).expect("explicit"));
        for value in [json!(42), Value::Null, json!("")] {
            f["stream"]["context"]["profile"] = value;
            assert!(observe("film", "encode", &f).is_err());
        }
    }

    #[test]
    fn film_transcode_preserves_context_and_registered_fields() {
        let text = "telex.aes=2\nprofile=aes.partial.v1\n\npath=$.a.b\nkind=ProseLiteral\nvalue=Hello\nx.example.note=café\n";
        let mut f = json!({"nodes":"tagged","telex":text,"registered_fields":["x.example.note"]});
        let result = observe("film", "transcode", &f).expect("transcode");
        assert_eq!(result["telex"], text);
        f["bytes_hex"] = result["bytes_hex"].clone();
        let decoded = observe("film", "decode", &f).expect("decode");
        assert_eq!(decoded["canonical_hex"], f["bytes_hex"]);
        assert_eq!(
            decoded["stream"]["context"],
            json!({"profile":"aes.partial.v1"})
        );
        assert_eq!(decoded["stream"]["events"][0]["x.example.note"], "café");
        assert_eq!(
            observe("film", "reencode", &f),
            Ok(json!({"canonical_hex":f["bytes_hex"]}))
        );
        f["stream"] = decoded["stream"].clone();
        assert_eq!(
            observe("film", "encode", &f),
            Ok(json!({"bytes_hex":f["bytes_hex"]}))
        );
        f["limits"] = json!({"max_events":0});
        for op in ["encode", "decode"] {
            assert_eq!(
                observe("film", op, &f),
                Err(json!({
                    "stage":"aes","code":"FILM_AES_INVALID","diagnostic_codes":["AES_LIMIT_EXCEEDED"]
                }))
            );
        }
    }

    #[test]
    fn film_reports_physical_location_only_when_requested() {
        let mut f = json!({"nodes":"tagged","bytes_hex":"4f5f5fff020008001405242e746167"});
        assert_eq!(
            observe("film", "decode", &f),
            Err(json!({"stage":"film","code":"FILM_INVALID_KIND"}))
        );
        f["locate"] = json!(true);
        assert_eq!(
            observe("film", "decode", &f),
            Err(json!({
                "stage":"film","code":"FILM_INVALID_KIND","offset":8,"component":"kind"
            }))
        );
        f["limits"] = json!({"max_input_bytes":0});
        assert_eq!(
            observe("film", "decode", &f),
            Err(json!({
                "stage":"film","code":"FILM_LIMIT_EXCEEDED","offset":0,"component":"stream"
            }))
        );
    }

    #[test]
    fn telex_error_envelopes_retain_line_presence() {
        let bad = json!({"version":2, "telex":"telex.aes=2\n\npath=$.a\npath=$.b\n"});
        let cr = json!({"version":2, "telex":"telex.aes=2\r"});
        for op in ["parse", "canonicalize"] {
            assert_eq!(
                observe("telex", op, &bad),
                Err(json!({"code":"TELEX_DUPLICATE_FIELD","line":4}))
            );
            assert_eq!(
                observe("telex", op, &cr),
                Err(json!({"code":"TELEX_BARE_CR","line":null}))
            );
        }
        assert_eq!(
            observe("telex", "diagnostics", &bad),
            Err(json!({"code":"TELEX_DUPLICATE_FIELD"}))
        );
    }

    #[test]
    fn telex_reports_explicit_context_and_repeated_diagnostics() {
        let f = json!({"nodes":"tagged", "telex":"telex.aes=2\nprofile=aes.partial.v1\n\npath=$.a\nkind=NodeLiteral\n\npath=$.b\nkind=NodeLiteral\n"});
        let parsed = observe("telex", "parse", &f).expect("parsed");
        assert_eq!(
            parsed["stream"]["context"],
            json!({"profile":"aes.partial.v1"})
        );
        assert_eq!(
            observe("telex", "diagnostics", &f),
            Ok(json!({
                "valid":false,"profile":"aes.partial.v1","diagnostic_codes":["AES_INVALID_TAG","AES_INVALID_TAG"]
            }))
        );
        let zero = json!({"telex":"telex.aes=2\n","limits":{"max_line_bytes":0}});
        assert_eq!(
            observe("telex", "canonicalize", &zero),
            Err(json!({"code":"TELEX_LIMIT_EXCEEDED","line":1}))
        );
    }

    #[test]
    fn diagnostics_collect_independent_errors_with_multiplicity() {
        let f = json!({"nodes":"tagged","stream":{"events":[
            {"path":"$.a","kind":"NodeLiteral","datatype":"custom",
             "generics":[{"kind":"StringLiteral","value":"int"}],"clarifiers":[]},
            {"path":"$.b","kind":"NodeLiteral"}
        ]}});
        assert_eq!(
            run("events", "diagnostics", &f),
            Ok(json!({
                "valid":false,"profile":"aes.complete.v1",
                "diagnostic_codes":["AES_INVALID_DATATYPE","AES_INVALID_TAG","AES_INVALID_TAG"]
            }))
        );
        assert_eq!(run("events", "read", &f), Err("AES_INVALID_DATATYPE"));
    }

    #[test]
    fn diagnostics_honor_context_registration_and_zero_limit() {
        let mut f = json!({"stream":{"context":{"profile":"aes.partial.v1"},
            "events":[{"path":"$.a.b","kind":"ObjectNode","x.test":"ok"}]},
            "registered_fields":["x.test"]});
        let check = |f: &Value| run("events", "diagnostics", f).expect("completed report");
        assert_eq!(
            check(&f),
            json!({"profile":"aes.partial.v1","valid":true,"diagnostic_codes":[]})
        );
        f["registered_fields"] = json!([]);
        assert_eq!(check(&f)["diagnostic_codes"], json!(["AES_UNKNOWN_FIELD"]));
        f["limits"] = json!({"max_events":0});
        assert_eq!(check(&f)["diagnostic_codes"], json!(["AES_LIMIT_EXCEEDED"]));
    }
}
