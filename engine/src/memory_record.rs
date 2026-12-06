//! Structured writer metadata. Describes a source, never grants authority.
//! Public adapters bind source_agent to their authenticated connection before
//! constructing this object. Native owner transports must preserve that trust
//! boundary; a string in JSON is not proof of an agent or of source entailment.
use crate::node::MemType;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA: &str = "memory-record/1";

pub fn input_schema() -> Value {
    serde_json::json!({"type":"object","additionalProperties":false,
        "required":["schema","category","source_agent","confidence","provenance"],
        "properties":{
            "schema":{"type":"string","const":SCHEMA},
            "category":{"type":"string","enum":["fact","decision","preference","task","discovery","handoff","test_result"]},
            "source_agent":{"type":"string","description":"Registry-qualified identity stamped by trusted transport, not authorization.","pattern":"^[A-Za-z0-9._-]{1,128}:bot:[1-9][0-9]*$"},
            "confidence":{"type":["number","null"],"minimum":0,"maximum":1,"description":"Writer confidence; null when unknown; not evidence verification."},
            "provenance":{"type":"array","minItems":1,"maxItems":16,"items":{"type":"object","additionalProperties":false,"required":["uri"],"properties":{
                "uri":{"type":"string","maxLength":1024,"description":"HTTPS source, node:ID reference, or conversation:user / conversation:assistant for what that party said in the conversation being saved from; presence does not establish entailment."},
                "revision":{"type":"string","minLength":1,"maxLength":256},
                "locator":{"type":"string","minLength":1,"maxLength":256}}}}}})
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRecord {
    pub schema: String,
    /// User-facing category, distinct from the native fast/slow store type.
    pub category: String,
    /// Registry-qualified identity supplied by the trusted writer adapter.
    pub source_agent: String,
    /// Unknown is null. Confidence is not retrieval importance or evidence proof.
    pub confidence: Option<f64>,
    pub provenance: Vec<Provenance>,
}

pub fn category_type(category: &str) -> Option<MemType> {
    Some(match category {
        "fact" => MemType::Semantic,
        "decision" => MemType::Decision,
        "preference" => MemType::Trait,
        "task" | "handoff" => MemType::Episodic,
        "discovery" | "test_result" => MemType::Observation,
        _ => return None,
    })
}

fn bounded(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

pub fn valid_agent_id(value: &str) -> bool {
    let Some((project, number)) = value.split_once(":bot:") else {
        return false;
    };
    !project.is_empty()
        && project.len() <= 128
        && project
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && number
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == number)
}

/// What was said in the conversation a record is saved from is a source in its
/// own right: a chat assistant has no document to cite for "the user told me"
/// or for its own answer. Exactly two forms, no free text; like every source
/// it describes where the record came from and proves nothing.
pub const CONVERSATION_SOURCES: [&str; 2] = ["conversation:user", "conversation:assistant"];

fn valid_uri(value: &str) -> bool {
    if !bounded(value, 1024) || value.chars().any(char::is_whitespace) {
        return false;
    }
    if CONVERSATION_SOURCES.contains(&value) {
        return true;
    }
    if let Some(id) = value.strip_prefix("node:") {
        return id
            .parse::<u64>()
            .is_ok_and(|n| n > 0 && n.to_string() == id);
    }
    let Some(rest) = value.strip_prefix("https://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    !authority.is_empty()
        && authority
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".:-[]".contains(&b))
}

impl MemoryRecord {
    pub fn validate(&self, mem_type: MemType) -> Result<(), &'static str> {
        if self.schema != SCHEMA {
            return Err("unsupported memory record schema");
        }
        if category_type(&self.category) != Some(mem_type) {
            return Err("memory category and native type disagree");
        }
        if !valid_agent_id(&self.source_agent) {
            return Err("invalid registry-qualified source_agent");
        }
        if self
            .confidence
            .is_some_and(|v| !v.is_finite() || !(0.0..=1.0).contains(&v))
        {
            return Err("confidence must be null or a finite number in 0..1");
        }
        if self.provenance.is_empty() || self.provenance.len() > 16 {
            return Err("provenance requires 1..16 source references");
        }
        let mut bytes = 0;
        for source in &self.provenance {
            if !valid_uri(&source.uri) {
                return Err("provenance requires HTTPS, a positive native node reference, or conversation:user / conversation:assistant");
            }
            bytes += source.uri.len();
            for field in [&source.revision, &source.locator].into_iter().flatten() {
                if !bounded(field, 256) {
                    return Err("invalid provenance revision/locator");
                }
                bytes += field.len();
            }
        }
        if bytes > 4096 {
            return Err("provenance exceeds 4096 bytes");
        }
        let text = serde_json::to_string(self).map_err(|_| "invalid memory record")?;
        refuse_credentials(&text)
    }
}

/// Distinguish real secret literals from code expressions in assignments.
/// Opt-in / switchable via SUBSTRATE_CODE_ASSIGN_EXEMPT=1 (default OFF / strict when unset).
pub fn code_assign_exempt_enabled() -> bool {
    std::env::var("SUBSTRATE_CODE_ASSIGN_EXEMPT")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Reuse the native vault's existing credential policy. Refuse rather than
/// persisting the original and relying on a prompt or a later export redaction.
/// The error never echoes the matched value. This is pattern detection, not a
/// guarantee that arbitrary secrets or sensitive personal data can be detected.
pub fn refuse_credentials(text: &str) -> Result<(), &'static str> {
    let mut counts = crate::vault_export::Redactions::default();
    let _ =
        crate::vault_export::redact_for_refusal(text, &mut counts, code_assign_exempt_enabled());
    if !counts.is_empty() || crate::vault_export::credential_shaped(text) {
        return Err("credential-shaped data refused; remove credentials before saving");
    }
    Ok(())
}

/// Every save, with or without a record envelope, from any writer (the gateway, a bot holding a
/// reader token, an import), is refused when its content is credential-shaped: one rule in the one
/// place every writer passes through. SUBSTRATE_PLAIN_CREDENTIAL_CHECK=off restores the earlier
/// behaviour for saves without an envelope.
pub fn plain_credential_check() -> bool {
    std::env::var("SUBSTRATE_PLAIN_CREDENTIAL_CHECK")
        .map(|v| v != "off")
        .unwrap_or(true)
}

pub fn parse(
    value: Option<&Value>,
    mem_type: MemType,
    content: &str,
) -> Result<Option<MemoryRecord>, &'static str> {
    let Some(value) = value else {
        if plain_credential_check() {
            refuse_credentials(content)?;
        }
        return Ok(None);
    };
    // Option<T> normally treats an absent field like null; the complete record
    // contract requires callers to say confidence:null when it is unknown.
    if value.get("confidence").is_none() {
        return Err("memory record requires confidence (null when unknown)");
    }
    let record: MemoryRecord =
        serde_json::from_value(value.clone()).map_err(|_| "invalid memory record shape")?;
    record.validate(mem_type)?;
    refuse_credentials(content)?;
    Ok(Some(record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn categories_are_explicit_and_do_not_change_native_enums() {
        for (category, native) in [
            ("fact", MemType::Semantic),
            ("decision", MemType::Decision),
            ("preference", MemType::Trait),
            ("task", MemType::Episodic),
            ("discovery", MemType::Observation),
            ("handoff", MemType::Episodic),
            ("test_result", MemType::Observation),
        ] {
            let record = json!({"schema":SCHEMA,"category":category,"source_agent":"proj_fixture:bot:1","confidence":null,"provenance":[{"uri":"https://example.invalid/source","revision":"rev1","locator":"section1"}]});
            assert!(parse(Some(&record), native, "non-sensitive content")
                .unwrap()
                .is_some());
            assert!(parse(Some(&record), MemType::Unknown, "non-sensitive content").is_err());
        }
    }
    #[test]
    fn reject_malformed_missing_or_spoofed_shapes_before_write() {
        let valid = json!({"schema":SCHEMA,"category":"fact","source_agent":"proj_fixture:bot:1","confidence":0.8,"provenance":[{"uri":"node:1"}]});
        for (field, value) in [
            ("source_agent", json!("ChatGPT")),
            ("confidence", json!(1.1)),
            ("confidence", json!(true)),
            ("provenance", json!([])),
            (
                "provenance",
                json!([{"uri":"https://user:pass@example.invalid"}]),
            ),
        ] {
            let mut bad = valid.clone();
            bad[field] = value;
            assert!(parse(Some(&bad), MemType::Semantic, "safe content").is_err());
        }
        let mut missing = valid.clone();
        missing.as_object_mut().unwrap().remove("confidence");
        assert!(parse(Some(&missing), MemType::Semantic, "safe content").is_err());
        let mut spoof = valid.clone();
        spoof["owner"] = json!(true);
        assert!(parse(Some(&spoof), MemType::Semantic, "safe content").is_err());
        assert!(parse(
            Some(&valid),
            MemType::Semantic,
            "password=only-a-dummy-test-value"
        )
        .is_err());
        assert!(parse(None, MemType::Unknown, "legacy content")
            .unwrap()
            .is_none());
    }
    #[test]
    fn a_plain_save_is_refused_when_its_content_is_credential_shaped() {
        // one test, so the environment switch is never raced by a parallel test
        std::env::remove_var("SUBSTRATE_PLAIN_CREDENTIAL_CHECK");
        assert!(parse(
            None,
            MemType::Unknown,
            "The wifi password=only-a-dummy-test-value"
        )
        .is_err());
        assert!(parse(
            None,
            MemType::Unknown,
            "key sk-ant-a1B2c3D4a1B2c3D4a1B2c3D4a1B2"
        )
        .is_err());
        for ok in [
            "Dana prefers rye bread.",
            "She used the password reset flow.",
            "Set max_tokens=900 for summaries.",
            "password=true",
            "api_key=$API_KEY",
        ] {
            assert!(
                parse(None, MemType::Unknown, ok).unwrap().is_none(),
                "{ok} must be saved"
            );
        }
        std::env::set_var("SUBSTRATE_PLAIN_CREDENTIAL_CHECK", "off");
        assert!(parse(
            None,
            MemType::Unknown,
            "The wifi password=only-a-dummy-test-value"
        )
        .unwrap()
        .is_none());
        std::env::set_var("SUBSTRATE_PLAIN_CREDENTIAL_CHECK", "on");
        assert!(parse(
            None,
            MemType::Unknown,
            "The wifi password=only-a-dummy-test-value"
        )
        .is_err());
        std::env::remove_var("SUBSTRATE_PLAIN_CREDENTIAL_CHECK");
    }
    #[test]
    fn a_conversation_is_a_source_in_exactly_two_forms() {
        let base = json!({"schema":SCHEMA,"category":"fact","source_agent":"proj_fixture:bot:1","confidence":null,"provenance":[{"uri":"node:1"}]});
        for uri in CONVERSATION_SOURCES {
            let mut ok = base.clone();
            ok["provenance"] = json!([{"uri":uri}]);
            let record = parse(
                Some(&ok),
                MemType::Semantic,
                "Assistant told the user on 2026-11-15: a safe test sentence",
            )
            .unwrap()
            .unwrap();
            assert_eq!(record.provenance[0].uri, uri);
            // with the optional fields, and next to another source
            ok["provenance"] = json!([{"uri":uri,"revision":"2026-11-15","locator":"third answer"},{"uri":"https://example.invalid/source"}]);
            assert!(parse(Some(&ok), MemType::Semantic, "safe content")
                .unwrap()
                .is_some());
            // it round-trips as stored
            let back: MemoryRecord =
                serde_json::from_value(serde_json::to_value(&record).unwrap()).unwrap();
            assert_eq!(back, record);
        }
        for uri in [
            "conversation:",
            "conversation:bot",
            "conversation:User",
            "Conversation:user",
            "conversation:user/1",
            "conversation:assistant?x=1",
            "conversation: user",
            "conversation:user\n",
            "conversation",
            "chat:user",
            "user",
        ] {
            let mut bad = base.clone();
            bad["provenance"] = json!([{"uri":uri}]);
            assert!(
                parse(Some(&bad), MemType::Semantic, "safe content").is_err(),
                "{uri} must be refused"
            );
        }
        // a conversation source lifts no other rule
        let mut cred = base.clone();
        cred["provenance"] = json!([{"uri":"conversation:assistant"}]);
        assert!(parse(
            Some(&cred),
            MemType::Semantic,
            "password=only-a-dummy-test-value"
        )
        .is_err());
        let mut agent = cred.clone();
        agent["source_agent"] = json!("ChatGPT");
        assert!(parse(Some(&agent), MemType::Semantic, "safe content").is_err());
    }

    #[test]
    fn secret_filter_v2_refusal_and_parity_tests() {
        let fp_cases = [
            "password = db.Column(db.String(120), nullable=False)",
            "password = data.get('password')",
            "password = request.form['password']",
            "password = PasswordField('Password', validators=[DataRequired()])",
            "def check_password(self, password):",
            "password = generate_password_hash(password)",
            "new_user = User(username=username, password=hashed_password)",
            "const password = req.body.password;",
            "let password: str = input(\"Enter password: \")",
            "password = os.environ.get(\"DB_PASSWORD\")",
        ];

        let sec_cases = [
            "password = \"hunter2!\"",
            "password = \"correct_horse_battery_staple\"",
            "db_password = \"P@ssw0rd2026!\"",
            "api_key = \"9f8e7d6c5b4a3210\"",
            "DB_PASSWORD=hunter2",
            "API_KEY=9f8e7d6c5b4a3210",
            "password = MySuperSecret",
            "Authorization: Bearer a1b2c3d4e5f6g7h8i9j0k1l2m3n4",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----",
            "sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
            "AKIA1234567890ABCDEF",
            "AIzaSyD1234567890abcdefghijklmnopqrstuv",
        ];

        let adv_cases = [
            "DB_PASSWORD=P@ss(w0rd)123!",
            "password=my[secret]99",
            "api_key=abc::def12345",
            "password=s3cr3t(2026)",
            "password=correct.horse.battery.staple",
            "api_key=prod.live_9f8e7d6c5b",
            "DB_PASS=my.real.secret2026",
            "password = \"your_prod_pw_9941\"",
            "api_key = \"replace_k8s_live_987\"",
            "secret = \"k8s_live_987_here\"",
            "password = \"secret\"",
            "DB_PASSWORD = \"password\"",
            "token=foo->bar999",
        ];

        // 1. Switch-off parity: SUBSTRATE_CODE_ASSIGN_EXEMPT unset (default)
        std::env::remove_var("SUBSTRATE_CODE_ASSIGN_EXEMPT");
        assert!(!code_assign_exempt_enabled());
        for s in fp_cases {
            if s.starts_with("def ") || s.starts_with("let ") {
                assert!(refuse_credentials(s).is_ok());
            } else {
                assert!(
                    refuse_credentials(s).is_err(),
                    "switch-off parity failed: code assignment was accepted: {s}"
                );
            }
        }
        for s in sec_cases {
            assert!(
                refuse_credentials(s).is_err(),
                "switch-off: secret leaked: {s}"
            );
        }
        for s in adv_cases {
            assert!(
                refuse_credentials(s).is_err(),
                "switch-off: adversarial leaked: {s}"
            );
        }

        // 2. Switch-on: SUBSTRATE_CODE_ASSIGN_EXEMPT=1
        std::env::set_var("SUBSTRATE_CODE_ASSIGN_EXEMPT", "1");
        assert!(code_assign_exempt_enabled());

        // Code false positives are accepted
        for s in fp_cases {
            assert!(
                refuse_credentials(s).is_ok(),
                "switch-on: code expression was refused: {s}"
            );
        }

        // Real secrets remain refused
        for s in sec_cases {
            assert!(
                refuse_credentials(s).is_err(),
                "switch-on: real secret leaked: {s}"
            );
        }

        // ALL 13 ADVERSARIAL CASES REMAIN REFUSED
        for s in adv_cases {
            assert!(
                refuse_credentials(s).is_err(),
                "switch-on: adversarial bypass succeeded: {s}"
            );
        }

        // 3. BEAM 100K 77 dropped records verification (if available on disk)
        let dropped_path = "/var/lib/augmem/eval-data/100K/dropped.txt";
        let nodes_path = "/var/lib/augmem/eval-data/100K/nodes.jsonl";
        if let (Ok(dropped_data), Ok(nodes_file)) = (
            std::fs::read_to_string(dropped_path),
            std::fs::File::open(nodes_path),
        ) {
            use std::collections::HashSet;
            use std::io::{BufRead, BufReader};
            let dropped_set: HashSet<String> = dropped_data
                .lines()
                .map(|l| l.trim().to_string())
                .filter(|l| !l.is_empty())
                .collect();
            let reader = BufReader::new(nodes_file);
            let mut recovered = 0;
            let mut retained = 0;
            for line in reader.lines().map_while(Result::ok) {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) {
                    let ns = v.get("namespace").and_then(|x| x.as_str()).unwrap_or("");
                    let title = v.get("title").and_then(|x| x.as_str()).unwrap_or("");
                    let key = format!("{ns}|{title}");
                    if dropped_set.contains(&key) {
                        let content = v.get("content").and_then(|x| x.as_str()).unwrap_or("");
                        if refuse_credentials(content).is_ok() {
                            recovered += 1;
                        } else {
                            retained += 1;
                        }
                    }
                }
            }
            assert_eq!(recovered + retained, 77, "must find all 77 dropped records");
            assert_eq!(
                recovered, 33,
                "exact recovered count under hardened rules must be 33"
            );
            assert_eq!(
                retained, 44,
                "exact retained count under hardened rules must be 44"
            );
        }

        // Cleanup
        std::env::remove_var("SUBSTRATE_CODE_ASSIGN_EXEMPT");
    }
}
