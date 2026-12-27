use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{parse_hex_address, BinaryAddress, ManagedSample};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CrossReference {
    pub from: u64,
    pub to: u64,
    pub ref_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub perm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refname: Option<String>,
}

/// Parses the two consecutive JSON arrays emitted by `aaaa;aflj;axlj`.
pub fn parse_functions_and_xrefs(stdout: &str) -> Result<(Vec<Value>, Vec<CrossReference>)> {
    let trimmed = stdout.trim_matches('\0').trim();
    let mut values = serde_json::Deserializer::from_str(trimmed).into_iter::<Value>();
    let functions_val = values
        .next()
        .context("radare2 returned no function list")?
        .context("parse radare2 function list JSON")?;
    let xrefs_val = values
        .next()
        .context("radare2 returned no cross-reference list")?
        .context("parse radare2 cross-reference list JSON")?;
    if values.next().is_some() {
        bail!("radare2 returned unexpected trailing output after aflj and axlj");
    }
    let functions = functions_val
        .as_array()
        .cloned()
        .context("radare2 aflj returned a non-array result")?;
    let xrefs_raw = xrefs_val
        .as_array()
        .context("radare2 axlj returned a non-array result")?;
    let mut xrefs = Vec::with_capacity(xrefs_raw.len());
    for entry in xrefs_raw {
        xrefs.push(parse_xref_entry(entry)?);
    }
    Ok((functions, xrefs))
}

fn parse_xref_entry(entry: &Value) -> Result<CrossReference> {
    let object = entry
        .as_object()
        .context("radare2 axlj entry is not a JSON object")?;
    let from = object
        .get("from")
        .and_then(Value::as_u64)
        .context("radare2 axlj entry is missing integer 'from'")?;
    let to = object
        .get("addr")
        .and_then(Value::as_u64)
        .context("radare2 axlj entry is missing integer 'addr'")?;
    let ref_type = object
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN")
        .to_string();
    Ok(CrossReference {
        from,
        to,
        ref_type,
        perm: optional_str(object, "perm"),
        name: optional_str(object, "name"),
        refname: optional_str(object, "refname"),
    })
}

fn optional_str(object: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(ToString::to_string)
}

/// Finds the start address of the analyzed function containing `address_va`, if any.
pub fn containing_function_va(functions: &[Value], address_va: u64) -> Option<u64> {
    let mut best: Option<(u64, u64)> = None;
    for item in functions {
        let start = item
            .get("address")
            .and_then(|addr| addr.get("value"))
            .and_then(Value::as_str)
            .and_then(|hex| parse_hex_address(hex).ok())?;
        let size = item.get("size").and_then(Value::as_u64).unwrap_or(0);
        let contains = if size == 0 {
            start == address_va
        } else {
            start <= address_va && address_va < start.saturating_add(size)
        };
        if contains && best.map_or(true, |(_, best_size)| size < best_size) {
            best = Some((start, size));
        }
    }
    best.map(|(start, _)| start)
}

/// Formats one indexed cross-reference in the same normalized BinaryAddress shape
/// returned by radare2 address queries.
pub fn reference_item_value(sample: &ManagedSample, xref: &CrossReference) -> Value {
    let mut object = serde_json::Map::new();
    object.insert(
        "from".into(),
        json!(BinaryAddress::static_va(
            sample.sample_sha256.clone(),
            sample.slice.clone(),
            xref.from,
        )),
    );
    object.insert(
        "to".into(),
        json!(BinaryAddress::static_va(
            sample.sample_sha256.clone(),
            sample.slice.clone(),
            xref.to,
        )),
    );
    object.insert("type".into(), json!(xref.ref_type));
    if let Some(perm) = &xref.perm {
        object.insert("perm".into(), json!(perm));
    }
    if let Some(name) = &xref.name {
        object.insert("name".into(), json!(name));
    }
    if let Some(refname) = &xref.refname {
        object.insert("refname".into(), json!(refname));
    }
    Value::Object(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_consecutive_aflj_and_axlj_arrays() {
        let raw = concat!(
            r#"[{"addr":4096,"name":"sym.main","size":32}]"#,
            "\n",
            r#"[{"from":4104,"addr":8192,"type":"CALL","perm":"--x","name":"sym.main+8","refname":"sym.imp.puts"}]"#,
            "\n\0"
        );
        let (funcs, xrefs) = parse_functions_and_xrefs(raw).expect("parse both arrays");
        assert_eq!(funcs.len(), 1);
        assert_eq!(xrefs.len(), 1);
        assert_eq!(xrefs[0].from, 4104);
        assert_eq!(xrefs[0].to, 8192);
        assert_eq!(xrefs[0].ref_type, "CALL");
        assert_eq!(xrefs[0].perm.as_deref(), Some("--x"));
        assert_eq!(xrefs[0].refname.as_deref(), Some("sym.imp.puts"));
    }

    #[test]
    fn rejects_missing_or_trailing_json_in_aflj_axlj() {
        assert!(parse_functions_and_xrefs("[]").is_err());
        assert!(parse_functions_and_xrefs("[] [] []").is_err());
        assert!(parse_functions_and_xrefs("[] [{\"from\":1}]").is_err());
    }

    #[test]
    fn resolves_containing_function_start_for_interior_and_boundary_addresses() {
        let sha = "a".repeat(64);
        let funcs = vec![
            json!({ "address": BinaryAddress::static_va(sha.clone(), None, 0x1000), "size": 0x40 }),
            json!({ "address": BinaryAddress::static_va(sha, None, 0x2000), "size": 0x10 }),
        ];
        assert_eq!(containing_function_va(&funcs, 0x1000), Some(0x1000));
        assert_eq!(containing_function_va(&funcs, 0x1028), Some(0x1000));
        assert_eq!(containing_function_va(&funcs, 0x103f), Some(0x1000));
        assert_eq!(containing_function_va(&funcs, 0x1040), None);
        assert_eq!(containing_function_va(&funcs, 0x2004), Some(0x2000));
    }
}
