// ident_split.rs: the reranker reads code-style identifiers as words. A record that states its
// answer only as `maxActiveRuns=4` or `max_concurrent_agents` or `engine.VerdictSome` is otherwise
// scored as unrelated to "max active runs" (live gold a13: KaLM best -3.6, told "nothing close").
// After each identifier the passage text gets its words in brackets, the original token kept:
// `maxActiveRuns (max active runs)=4`. A text with no identifier comes back byte-for-byte
// unchanged, so its cached KaLM encoding stays valid. No model, no switch, no stored data changed:
// only the reranker's passage text.

/// Most identifiers expanded per passage (bounds the added length; the 1500-character cut still applies after).
const MAX_EXPANSIONS: usize = 24;

/// Split one token into words at camelCase boundaries, `_` and `.`; None when it is not a multi-word identifier.
/// Every part must be letters optionally followed by digits (`v2`, `K50` ok; `tailabc123`, `1.2.3`, hex hashes not),
/// and at least two parts must have two or more letters, so versions, numbers, hashes and initials are left alone.
pub fn ident_words(tok: &str) -> Option<Vec<String>> {
    if tok.len() < 4 || tok.len() > 80 || !tok.is_ascii() {
        return None;
    }
    let b = tok.as_bytes();
    if !b[0].is_ascii_alphabetic() {
        return None;
    }
    let mut parts: Vec<String> = Vec::new();
    for seg in tok.split(|c| c == '_' || c == '.') {
        if seg.is_empty() {
            continue;
        }
        // camel split: lower|digit -> Upper, and UPPER-run -> Upper+lower ("HTTPServer" -> HTTP, Server)
        let s = seg.as_bytes();
        let mut start = 0;
        for i in 1..s.len() {
            let (p, c) = (s[i - 1], s[i]);
            let n = s.get(i + 1).copied();
            let boundary = ((p.is_ascii_lowercase() || p.is_ascii_digit())
                && c.is_ascii_uppercase())
                || (p.is_ascii_uppercase()
                    && c.is_ascii_uppercase()
                    && n.map_or(false, |x| x.is_ascii_lowercase()));
            if boundary {
                parts.push(seg[start..i].to_string());
                start = i;
            }
        }
        parts.push(seg[start..].to_string());
    }
    if parts.len() < 2 {
        return None;
    }
    // A camelCase-only word that starts upper case with two parts is usually a name, not code (YouTube, PowerPoint,
    // McDonald, JavaScript): left alone. lowerCamel (maxActiveRuns), three or more parts, `_` and `.` forms are code.
    let camel_only = !tok.contains('_') && !tok.contains('.');
    if camel_only && parts.len() == 2 && b[0].is_ascii_uppercase() {
        return None;
    }
    // A plain two-part dotted word with a short lower-case end is a file name or a web address (util.py, arxiv.org), and
    // anything under www. is an address: not code words.
    let dotted_only = !tok.contains('_') && tok.matches('.').count() >= 1;
    if tok.to_ascii_lowercase().starts_with("www.") {
        return None;
    }
    if dotted_only && parts.len() == 2 && tok.split('.').count() == 2 {
        let last = tok.rsplit('.').next().unwrap_or("");
        if last.len() <= 4 && last.bytes().all(|c| c.is_ascii_lowercase()) {
            return None;
        }
    }
    for p in &parts {
        let letters = p.bytes().take_while(|c| c.is_ascii_alphabetic()).count();
        if letters == 0 || !p.bytes().skip(letters).all(|c| c.is_ascii_digit()) {
            return None;
        }
    }
    if parts
        .iter()
        .filter(|p| p.bytes().filter(|c| c.is_ascii_alphabetic()).count() >= 2)
        .count()
        < 2
    {
        return None;
    }
    Some(parts.into_iter().map(|p| p.to_ascii_lowercase()).collect())
}

fn ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'.'
}

/// The passage with each identifier followed by its words in brackets (first occurrence of each identifier only).
pub fn expand_identifiers(text: &str) -> String {
    let b = text.as_bytes();
    let mut out: Option<String> = None; // allocated only when something is expanded
    let mut seen: Vec<String> = Vec::new();
    let (mut i, mut copied) = (0usize, 0usize);
    while i < b.len() {
        if !ident_byte(b[i])
            || (i > 0
                && (ident_byte(b[i - 1])
                    || b[i - 1] == b'/'
                    || b[i - 1] == b'@'
                    || b[i - 1] == b'-'))
        {
            i += 1;
            continue;
        }
        let mut j = i;
        while j < b.len() && ident_byte(b[j]) {
            j += 1;
        }
        // a token is a whole run of [A-Za-z0-9_.]; a trailing sentence dot is not part of it
        let mut end = j;
        while end > i && b[end - 1] == b'.' {
            end -= 1;
        }
        let after = b.get(j).copied();
        let in_path = matches!(after, Some(b'/') | Some(b'@')) || text[i..end].contains("..");
        if !in_path && seen.len() < MAX_EXPANSIONS {
            let tok = &text[i..end];
            if let Some(words) = ident_words(tok) {
                if !seen.iter().any(|s| s == tok) {
                    let o = out.get_or_insert_with(|| String::with_capacity(text.len() + 64));
                    o.push_str(&text[copied..end]);
                    o.push_str(" (");
                    o.push_str(&words.join(" "));
                    o.push(')');
                    copied = end;
                    seen.push(tok.to_string());
                }
            }
        }
        i = j;
    }
    match out {
        None => text.to_string(),
        Some(mut o) => {
            o.push_str(&text[copied..]);
            o
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn camel_snake_dotted_split_and_keep_the_token() {
        assert_eq!(expand_identifiers("architecture: maxActiveRuns=4, maxConcurrentAgents=8"),
                   "architecture: maxActiveRuns (max active runs)=4, maxConcurrentAgents (max concurrent agents)=8");
        assert_eq!(
            expand_identifiers("set max_turns to 30"),
            "set max_turns (max turns) to 30"
        );
        assert_eq!(
            expand_identifiers("edit release_asof.go now"),
            "edit release_asof.go (release asof go) now"
        );
        assert_eq!(
            expand_identifiers("call console.logError(x)"),
            "call console.logError (console log error)(x)"
        );
        assert_eq!(
            expand_identifiers("call engine.VerdictSome() first."),
            "call engine.VerdictSome (engine verdict some)() first."
        );
        assert_eq!(
            expand_identifiers("HTTPServerConfig runs"),
            "HTTPServerConfig (http server config) runs"
        );
        assert_eq!(
            expand_identifiers("engine.VerdictSome"),
            "engine.VerdictSome (engine verdict some)"
        );
        assert_eq!(
            expand_identifiers("AUG_MEMORY_RECALL_K=50"),
            "AUG_MEMORY_RECALL_K (aug memory recall k)=50"
        );
    }
    #[test]
    fn plain_text_is_byte_identical() {
        for t in [
            "",
            "plain note about the plan.",
            "Customer-editable limits cannot change these ceilings.",
            "Date: 2023/05/20 (Sat) 02:21\nCaroline: hello there",
            "über straße 東京 données",
            "ends with a dot.",
        ] {
            assert_eq!(expand_identifiers(t), t);
        }
    }
    #[test]
    fn versions_numbers_hashes_urls_paths_and_initials_are_left_alone() {
        for t in [
            "release v1.2.3 and 2026.11.29",
            "exe 39bdf6b234ef",
            "see https://host-a.example.internal/a/b",
            "file /var/lib/augmem/data",
            "mail a.b@c.com",
            "U.S. and e.g. and i.e. stay",
            "rc9 and K50 alone",
            "path ../foo.bar",
            "watched YouTube in PowerPoint at McDonald with JavaScript",
            "HTTPServer",
            "see arxiv.org and util.py and www.aclweb.org/anthology",
        ] {
            assert_eq!(expand_identifiers(t), t, "{t}");
        }
    }
    #[test]
    fn each_identifier_once_and_bounded() {
        assert_eq!(
            expand_identifiers("maxRuns and maxRuns"),
            "maxRuns (max runs) and maxRuns"
        );
        let many: String = (0..40).map(|i| format!("fooBar{i} ")).collect();
        let n = expand_identifiers(&many).matches(" (foo bar").count();
        assert_eq!(n, MAX_EXPANSIONS);
        assert_eq!(
            ident_words("fooBar"),
            Some(vec!["foo".into(), "bar".into()])
        );
        assert_eq!(ident_words("FooBar"), None);
        assert_eq!(
            ident_words("FooBarBaz"),
            Some(vec!["foo".into(), "bar".into(), "baz".into()])
        );
        assert_eq!(ident_words("iPhone"), None); // one-letter part: not two parts of two letters
        assert_eq!(
            ident_words("readV2Path"),
            Some(vec!["read".into(), "v2".into(), "path".into()])
        );
    }
}
