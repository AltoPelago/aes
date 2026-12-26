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
        return Ok(FilmStream {
            profile: doc.profile,
            profile_explicit: doc.profile_explicit,
            projection: doc.projection,
            projection_explicit: doc.projection_explicit,
            records: doc.records,
        });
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
fn run(lane: &str, op: &str, f: &Value) -> Result<Value> {
    let nodes = if f["nodes"] == "tagged" {
        Nodes::Tagged
    } else {
        Nodes::Indexed
    };
    match op {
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
    let result = run(req["lane"].as_str().expect("lane"), op, f);
    let errors = result
        .as_ref()
        .err()
        .map(|e| vec![json!({"code":e})])
        .unwrap_or_default();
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
