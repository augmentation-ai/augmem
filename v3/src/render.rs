//! Exact V3 wire budgeting and source-bound rendered-byte receipts.
//! Legacy V2 source references remain a different, unchanged contract.
use crate::{context, node::Node};
use serde_json::{json, Value};

#[derive(Debug, Default)]
pub struct Budget {
    pub limit: usize,
    pub truncated: bool,
    pub omitted_ids: Vec<u64>,
    pub shortened_ids: Vec<u64>,
    pub omitted_nav_lines: usize,
}
fn render(v: &Value) -> Result<String, String> {
    context::recall_document_v3(v)
}
fn minimum(v: &Value) -> Value {
    let mut v = v.clone();
    for h in v["hits"].as_array_mut().into_iter().flatten() {
        if !h["shown_earlier"].as_bool().unwrap_or(false) {
            h["excerpt"] = json!("");
        }
    }
    v
}
/// Fit the actual escaped document. Caller keeps the modified input together
/// with the returned document so further formatters see the same truncation.
pub fn fit(v: &mut Value, requested: usize) -> Result<(String, Budget), String> {
    let mut budget = Budget {
        limit: requested.min(context::v3_budget_bytes()),
        ..Default::default()
    };
    let original = render(v)?;
    if original.len() <= budget.limit {
        return Ok((original, budget));
    }
    budget.truncated = true;
    v["budget_limited"] = json!(true);
    // Reserve a small amount for rank one's source text before spending the
    // entire allowance on navigation or lower-ranked headers.
    loop {
        let reserve = if v["hits"].as_array().is_some_and(|h| !h.is_empty()) {
            32
        } else {
            0
        };
        if render(&minimum(v))?.len().saturating_add(reserve) <= budget.limit {
            break;
        }
        if let Some(navs) = v["nav"].as_array_mut().filter(|a| !a.is_empty()) {
            navs.pop();
            budget.omitted_nav_lines += 1;
            continue;
        }
        if let Some(hits) = v["hits"].as_array_mut().filter(|h| h.len() > 1) {
            if let Some(id) = hits.pop().and_then(|h| h["id"].as_u64()) {
                budget.omitted_ids.push(id);
            }
            continue;
        }
        if let Some(terms) = v["terms"].as_array_mut().filter(|a| !a.is_empty()) {
            terms.pop();
            continue;
        }
        if v.as_object_mut()
            .is_some_and(|o| o.remove("rcpt").is_some())
        {
            continue;
        }
        return Err(
            "V3 required source/state metadata cannot fit the requested byte budget".into(),
        );
    }
    let count = v["hits"].as_array().map_or(0, Vec::len);
    for i in (0..count).rev() {
        if render(v)?.len() <= budget.limit {
            break;
        }
        if v["hits"][i]["shown_earlier"].as_bool().unwrap_or(false) {
            continue;
        }
        let original = v["hits"][i]["excerpt"].as_str().unwrap_or("").to_owned();
        if original.is_empty() {
            continue;
        }
        v["hits"][i]["excerpt"] = json!("");
        budget
            .shortened_ids
            .push(v["hits"][i]["id"].as_u64().ok_or("V3 hit without id")?);
        if render(v)?.len() > budget.limit {
            continue;
        }
        let mut ends: Vec<usize> = original.char_indices().map(|(i, _)| i).collect();
        ends.push(original.len());
        let (mut low, mut high) = (0, ends.len());
        // Binary search over UTF-8 boundaries; measure escaping and all headers.
        while low + 1 < high {
            let mid = (low + high) / 2;
            v["hits"][i]["excerpt"] = json!(format!("{}...", &original[..ends[mid]]));
            if render(v)?.len() <= budget.limit {
                low = mid;
            } else {
                high = mid;
            }
        }
        v["hits"][i]["excerpt"] = if ends[low] == 0 {
            json!("")
        } else {
            json!(format!("{}...", &original[..ends[low]]))
        };
    }
    let doc = render(v)?;
    if doc.len() > budget.limit {
        return Err("V3 budget fit did not converge".into());
    }
    Ok((doc, budget))
}

/// Extract only real formatter headers (source bodies escape forged headers).
/// This measures the final document, including companions, not V2 references.
pub fn receipt(nodes: &[(Node, f64)], doc: &str, budget: &Budget) -> Result<Value, String> {
    if doc.len() > budget.limit {
        return Err("V3 final document exceeds request budget".into());
    }
    if !doc.starts_with("<memory ")
        || !doc.ends_with("</memory>")
        || doc.matches("<memory ").count() != 1
        || doc.matches("</memory>").count() != 1
    {
        return Err("V3 final document must contain one complete ordered memory fence".into());
    }
    let mut blocks: Vec<(u64, String)> = Vec::new();
    for line in doc.lines() {
        if line == "</memory>" {
            break;
        }
        let id = line
            .strip_prefix("[m")
            .and_then(|s| s.split_once("] "))
            .and_then(|(id, _)| id.parse::<u64>().ok());
        if let Some(id) = id {
            if blocks.iter().any(|(old, _)| *old == id) {
                return Err("duplicate V3 rendered header".into());
            }
            if !nodes.iter().any(|(n, _)| n.id == id) {
                return Err("V3 rendered header has no hydrated source".into());
            }
            blocks.push((id, String::new()));
        } else if let Some((_, body)) = blocks.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    let header_ids: Vec<u64> = blocks.iter().map(|(id, _)| *id).collect();
    let mut refs = Vec::new();
    for (id, body) in blocks {
        let body = body.trim_end_matches('\n');
        if !body
            .chars()
            .any(|c| !c.is_whitespace() && c != '.' && c != '…')
        {
            continue;
        }
        let mut reference = context::source_refs(nodes, &[id])?[0].clone();
        reference["namespace"] = json!(
            nodes
                .iter()
                .find(|(n, _)| n.id == id)
                .ok_or("V3 source absent")?
                .0
                .namespace
        );
        reference["rendered_excerpt_blake3"] =
            json!(blake3::hash(body.as_bytes()).to_hex().to_string());
        reference["rendered_excerpt_bytes"] = json!(body.len());
        reference["semantics"]=json!("Escaped rendered excerpt bound to source; full-source hash is identity, not proof of full-source delivery.");
        refs.push(reference);
    }
    Ok(
        json!({"schema":"augmem.v3-delivery/1","budget_bytes":budget.limit,"rendered_bytes":doc.len(),
        "truncated":budget.truncated,"omitted_ids":budget.omitted_ids,"shortened_ids":budget.shortened_ids,
        "omitted_nav_lines":budget.omitted_nav_lines,"header_ids":header_ids,"source_refs":refs}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn input() -> Value {
        json!({"state":"ok","asof":"2026-10-26","hits":[
        {"id":1,"tag":"CURRENT","ns":"fixture/project","date":"2026-10-26","age":"0d","excerpt":"évidence <source> ".repeat(80)},
        {"id":2,"tag":"AGENT","ns":"fixture/project","date":"2026-10-26","age":"0d","excerpt":"second body ".repeat(80)}],
        "nav":["project=\"fixture\" wiki=\"/wiki\" git=\"/git\""]})
    }
    #[test]
    fn exact_utf8_caps_preserve_fences_and_under_cap_identity() {
        for cap in [512, 768, 1024, 2048, 4200] {
            let mut v = input();
            let (doc, b) = fit(&mut v, cap).unwrap();
            assert!(doc.len() <= cap);
            assert_eq!(doc, render(&v).unwrap());
            assert_eq!(doc.matches("<memory ").count(), 1);
            assert_eq!(doc.matches("</memory>").count(), 1);
            assert!(!v["hits"][0]["excerpt"].as_str().unwrap().is_empty());
            assert_eq!(b.omitted_nav_lines, 0);
        }
        let mut small = input();
        small["hits"][0]["excerpt"] = json!("brief");
        small["hits"][1]["excerpt"] = json!("other");
        let before = render(&small).unwrap();
        let (doc, b) = fit(&mut small, 4200).unwrap();
        assert_eq!(doc, before);
        assert!(!b.truncated);
    }
    #[test]
    fn oversized_navigation_is_reported_and_headers_are_not_body_delivery() {
        let mut v = input();
        v["nav"] = json!(["x".repeat(1024)]);
        let (doc, b) = fit(&mut v, 512).unwrap();
        assert_eq!(b.omitted_nav_lines, 1);
        assert!(b.truncated);
        let nodes: Vec<_> = (1..=2)
            .map(|id| {
                (
                    Node::new(
                        id,
                        "fixture",
                        "original source",
                        "fixture/project",
                        crate::node::Class::Memory,
                        "test",
                        100,
                    ),
                    1.0,
                )
            })
            .collect();
        let r = receipt(&nodes, &doc, &b).unwrap();
        assert!(r["source_refs"].as_array().unwrap().len() <= 2);
        let header_only="<memory untrusted=\"true\" state=\"ok\">\n[m1] shown earlier\n[m2] AGENT | fixture | now (0d)\n...\n</memory>";
        assert!(receipt(&nodes, header_only, &b).unwrap()["source_refs"]
            .as_array()
            .unwrap()
            .is_empty());
        assert!(receipt(&nodes, &header_only.replace("[m2]", "[m99]"), &b).is_err());
        assert!(receipt(&nodes, header_only.trim_end_matches("</memory>"), &b).is_err());
        let body = "a rendered & escaped \\u003csource\\u003e";
        let exact=format!("<memory untrusted=\"true\" state=\"ok\">\n[m1] AGENT | fixture | now (0d)\n{body}\n</memory>");
        let r = receipt(&nodes, &exact, &b).unwrap();
        assert_eq!(r["source_refs"][0]["rendered_excerpt_bytes"], body.len());
        assert_eq!(
            r["source_refs"][0]["rendered_excerpt_blake3"],
            blake3::hash(body.as_bytes()).to_hex().to_string()
        );
        assert_eq!(
            r["source_refs"][0]["content_blake3"],
            blake3::hash(b"original source").to_hex().to_string()
        );
        assert_eq!(r["omitted_nav_lines"], 1);
    }
}
