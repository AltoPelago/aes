fn descriptor_fields(descriptor: &DatatypeDescriptor) -> Map<String, Value> {
    let generics = descriptor
        .generics
        .iter()
        .map(|arg| match arg {
            GenericArgument::Datatype(nested) => Value::Object(descriptor_fields(nested)),
            GenericArgument::NumberLiteral(value) => {
                json!({"kind": "NumberLiteral", "value": value})
            }
        })
        .collect();
    let clarifiers = descriptor
        .clarifiers
        .iter()
        .map(|value| {
            json!({
                "kind": match value.kind {
                    ClarifierKind::StringLiteral => "StringLiteral",
                    ClarifierKind::NumberLiteral => "NumberLiteral",
                },
                "value": value.value,
            })
        })
        .collect();
    Map::from_iter([
        ("datatype".to_owned(), json!(descriptor.datatype)),
        ("generics".to_owned(), Value::Array(generics)),
        ("clarifiers".to_owned(), Value::Array(clarifiers)),
    ])
}

fn record_json(record: &TelexRecord) -> Value {
    let mut fields: Map<String, Value> = record
        .fields()
        .iter()
        .map(|(key, value)| (key.clone(), json!(value)))
        .collect();
    if let Some(descriptor) = record.datatype() {
        fields.extend(descriptor_fields(descriptor));
    }
    Value::Object(fields)
}

use aes_telex::{film::FilmStream, *};
use serde_json::{Map, Value, json};
pub type Result<T> = std::result::Result<T, &'static str>;

fn descriptor(row: &Value) -> Result<DatatypeDescriptor> {
    let field = |k: &str| row[k].as_array().ok_or("AES_INVALID_DATATYPE");
    let datatype = row["datatype"]
        .as_str()
        .ok_or("AES_INVALID_DATATYPE")?
        .to_owned();
    let generics = field("generics")?
        .iter()
        .map(|v| {
            if v.get("datatype").is_some() && v.as_object().is_some_and(|obj| obj.len() == 3) {
                descriptor(v).map(GenericArgument::Datatype)
            } else if v["kind"] == "NumberLiteral" {
                // Preserve historical numeric arguments for rejection by AES.
                Ok(GenericArgument::NumberLiteral(
                    v["value"]
                        .as_str()
                        .ok_or("AES_INVALID_DATATYPE")?
                        .to_owned(),
                ))
            } else {
                Err("AES_INVALID_DATATYPE")
            }
        })
        .collect::<Result<_>>()?;
    let clarifiers = field("clarifiers")?
        .iter()
        .map(|v| {
            if v.as_object().is_none_or(|obj| obj.len() != 2) {
                return Err("AES_INVALID_DATATYPE");
            }
            let kind = match v["kind"].as_str() {
                Some("StringLiteral") => ClarifierKind::StringLiteral,
                Some("NumberLiteral") => ClarifierKind::NumberLiteral,
                _ => return Err("AES_INVALID_DATATYPE"),
            };
            Ok(DatatypeClarifier {
                kind,
                value: v["value"]
                    .as_str()
                    .ok_or("AES_INVALID_DATATYPE")?
                    .to_owned(),
            })
        })
        .collect::<Result<_>>()?;
    Ok(DatatypeDescriptor {
        datatype,
        generics,
        clarifiers,
    })
}

// A malformed descriptor has no native representation. During diagnostic
// collection keep the other fields so ancestry and independent errors survive.
pub fn record_from_json(row: &Value, errors: &mut Vec<&'static str>) -> Result<TelexRecord> {
    let obj = row.as_object().ok_or("AES_INVALID_EVENT")?;
    let mut fields = obj
        .iter()
        .filter(|(k, _)| !matches!(k.as_str(), "generics" | "clarifiers"))
        .filter_map(|(k, v)| match v.as_str() {
            Some(value) => Some((k.clone(), value.to_owned())),
            None => {
                errors.push("AES_INVALID_PAYLOAD");
                // Preserve presence where it independently controls field
                // admission. A dual address must never enter either index.
                // These empty slots are diagnostic-only and cannot be emitted.
                let presence_only = match k.as_str() {
                    "header" => obj.contains_key("path"),
                    "path" => obj.contains_key("header"),
                    "value" => matches!(
                        row["kind"].as_str(),
                        Some("ObjectNode" | "ListNode" | "TupleLiteral" | "NodeLiteral")
                    ),
                    "kind" | "datatype" | "identity" | "origin" | "span" => false,
                    _ => true, // tag or extension
                };
                presence_only.then(|| (k.clone(), String::new()))
            }
        })
        .collect::<Vec<_>>();
    let components = ["datatype", "generics", "clarifiers"]
        .iter()
        .filter(|key| obj.contains_key(**key))
        .count();
    match components {
        0 => return Ok(TelexRecord::new(fields)),
        3 => match descriptor(row) {
            Ok(desc) => return Ok(TelexRecord::with_datatype(fields, desc)),
            Err(code) => errors.push(code),
        },
        _ => errors.push("AES_DATATYPE_COMPONENTS"),
    }
    fields.retain(|(name, _)| name != "datatype");
    Ok(TelexRecord::new(fields))
}

// Diagnostic callers may still validate the representable fields. Never
// emit the partial stream when conversion reported any errors.
pub fn collect_stream(
    stream: &Value,
    max_events: usize,
    errors: &mut Vec<&'static str>,
) -> Result<FilmStream> {
    let ctx = &stream["context"];
    let context = |name: &str| {
        ctx.get(name)
            .map(|value| {
                value
                    .as_str()
                    .filter(|v| !v.is_empty())
                    .ok_or("FILM_INVALID_CONTEXT")
            })
            .transpose()
    };
    let profile = context("profile")?;
    let projection = context("projection")?;
    let rows = stream["events"].as_array().ok_or("AES_INVALID_EVENT")?;
    let mut records = Vec::new();
    if rows.len() > max_events {
        errors.push("AES_LIMIT_EXCEEDED");
    } else {
        records.reserve(rows.len());
        for row in rows {
            match record_from_json(row, errors) {
                Ok(record) => records.push(record),
                Err(code) => errors.push(code),
            }
        }
    }
    Ok(FilmStream {
        profile: profile.unwrap_or(COMPLETE_AES_PROFILE).to_owned(),
        profile_explicit: profile.is_some(),
        projection: projection.map(str::to_owned),
        projection_explicit: projection.is_some(),
        records,
    })
}

pub fn from_json(stream: &Value) -> Result<FilmStream> {
    let mut errors = Vec::new();
    let stream = collect_stream(stream, usize::MAX, &mut errors)?;
    match errors.first() {
        Some(&code) => Err(code),
        None => Ok(stream),
    }
}
pub fn to_json(stream: &FilmStream) -> Value {
    let mut context = json!({});
    if stream.profile_explicit {
        context["profile"] = json!(stream.profile);
    }
    if stream.projection_explicit {
        context["projection"] = json!(stream.projection);
    }
    json!({"context":context,"events":stream.records.iter().map(record_json).collect::<Vec<_>>()})
}
pub fn bytes(s: &Value) -> Vec<u8> {
    s.as_str()
        .expect("hex")
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).expect("ascii"), 16).expect("hex"))
        .collect()
}
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for b in bytes {
        write!(s, "{b:02x}").expect("string");
    }
    s
}
