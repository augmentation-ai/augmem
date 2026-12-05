//! Exercise the actual production reranker policy API with a recording model.
use rerank_rs::{
    live::{serve_order_with_model_texts, LivePolicy},
    Model,
};
fn pol() -> LivePolicy {
    LivePolicy::python_live()
}
fn cands(texts: &[&str]) -> Vec<(String, String)> {
    texts
        .iter()
        .enumerate()
        .map(|(i, s)| ((100 + 7 * i).to_string(), s.to_string()))
        .collect()
}

#[test]
fn turn_context_origin_first_preserves_candidate_identity() {
    struct CandidateIndexSpy(std::cell::RefCell<Option<(Vec<String>, Vec<usize>, Vec<usize>)>>);
    impl Model for CandidateIndexSpy {
        fn margins(&self, _: &str, _: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
            Ok(vec![0.0; idx.len()])
        }
        fn margins_with_candidate_indices(
            &self,
            _: &str,
            texts: &[String],
            idx: &[usize],
            original_indices: &[usize],
        ) -> anyhow::Result<Vec<f32>> {
            self.0.replace(Some((
                texts.to_vec(),
                idx.to_vec(),
                original_indices.to_vec(),
            )));
            Ok(vec![0.0; idx.len()])
        }
    }
    let body = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty";
    let wrapper = format!("FILE x.md in folder docs first 100 characters of 900 extracted: {body}");
    let candidates = vec![
        ("101".into(), wrapper),
        ("108".into(), "unrelated words entirely here".into()),
        ("115".into(), format!("notes\n{body} more")),
    ];
    let model_context = vec![
        "context-zero".into(),
        "context-one".into(),
        "context-two".into(),
    ];
    let spy = CandidateIndexSpy(std::cell::RefCell::new(None));
    let out =
        serve_order_with_model_texts(&spy, &pol(), "qqq rrr", &candidates, Some(&model_context));
    assert_eq!(out.outcome, "model");
    let (docs, selected, original_indices) = spy.0.into_inner().unwrap();
    assert_eq!(selected, vec![0, 1, 2]);
    assert_eq!(
        original_indices
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        [0, 1, 2].into()
    );
    for (position, &original) in original_indices.iter().enumerate() {
        assert_eq!(docs[position], model_context[original]);
    }
    assert!(
        original_indices.iter().position(|&i| i == 2).unwrap()
            < original_indices.iter().position(|&i| i == 0).unwrap(),
        "the context mapping must follow origin-first order"
    );
}

struct FailingModel(&'static str);
impl Model for FailingModel {
    fn margins(&self, _: &str, _: &[String], _: &[usize]) -> anyhow::Result<Vec<f32>> {
        anyhow::bail!("{}", self.0)
    }
}
struct ContextSpy {
    expected: Vec<String>,
    calls: std::cell::Cell<usize>,
}
impl Model for ContextSpy {
    fn margins(&self, _: &str, texts: &[String], idx: &[usize]) -> anyhow::Result<Vec<f32>> {
        self.calls.set(self.calls.get() + 1);
        assert_eq!(
            idx.iter().map(|&i| texts[i].clone()).collect::<Vec<_>>(),
            self.expected
        );
        Ok(vec![0.0; idx.len()])
    }
}

#[test]
fn context_words_do_not_trigger_a_verbatim_policy_shortcut() {
    let c = cands(&["aaa", "bbb"]);
    let context: Vec<String> = vec!["alpha beta gamma".into(), "other model document".into()];
    let spy = ContextSpy {
        expected: context.clone(),
        calls: std::cell::Cell::new(0),
    };
    let out = serve_order_with_model_texts(&spy, &pol(), "alpha beta gamma", &c, Some(&context));
    assert_eq!(out.outcome, "model");
    assert_eq!(spy.calls.get(), 1);
    // The same words in the original passage still permit the native policy.
    let original = cands(&["alpha beta gamma", "bbb"]);
    let out = serve_order_with_model_texts(
        &FailingModel("must not score"),
        &pol(),
        "alpha beta gamma",
        &original,
        Some(&context),
    );
    assert_eq!(out.outcome, "text");
}

#[test]
fn changing_model_documents_cannot_change_policy_text_fallback() {
    let candidates = cands(&["alpha beta gamma", "unrelated policy text"]);
    let context_a = vec!["context one".to_string(), "context two".to_string()];
    let context_b = vec![
        "different context mentioning alpha beta gamma".to_string(),
        "other".to_string(),
    ];
    let first = serve_order_with_model_texts(
        &FailingModel("must not score"),
        &pol(),
        "alpha beta gamma",
        &candidates,
        Some(&context_a),
    );
    let second = serve_order_with_model_texts(
        &FailingModel("must not score"),
        &pol(),
        "alpha beta gamma",
        &candidates,
        Some(&context_b),
    );
    assert_eq!(first.outcome, "text");
    assert_eq!(second.outcome, "text");
    assert_eq!(
        first.order, second.order,
        "policy fallback must depend on original candidate text only"
    );
    assert_eq!(first.order, vec![0, 1]);
    assert_eq!(first.forwards, 0);
    assert_eq!(second.forwards, 0);
}

#[test]
fn engine_context_api_rejects_misaligned_model_documents_before_reranking() {
    let ids = [11_u64, 22];
    let policy_texts = vec!["original one".to_string(), "original two".to_string()];
    let malformed_model_texts = vec!["one contextual document".to_string()];
    let report = crate::kalm_wire::rerank_ids_pol_report_with_context(
        "query",
        &ids,
        &policy_texts,
        &Default::default(),
        Some(&malformed_model_texts),
    );
    assert_eq!(report.outcome, "invalid_model_documents");
    assert_eq!(report.ids, ids);
    assert_eq!(report.forwards, 0);
}

#[test]
fn context_follows_origin_first_reordering_by_position_not_text() {
    let body = "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty";
    let c = vec![
        (
            "1".into(),
            format!("FILE x.md in folder docs first 100 characters of 900 extracted: {body}"),
        ),
        ("2".into(), "unrelated words entirely here".into()),
        ("3".into(), format!("notes\n{body} more")),
    ];
    let context: Vec<String> = vec![
        "context for wrapper".into(),
        "context for unrelated".into(),
        "context for origin".into(),
    ];
    let spy = ContextSpy {
        expected: vec![context[2].clone(), context[0].clone(), context[1].clone()],
        calls: std::cell::Cell::new(0),
    };
    let out = serve_order_with_model_texts(&spy, &pol(), "qqq rrr", &c, Some(&context));
    assert_eq!(out.outcome, "model");
    assert_eq!(spy.calls.get(), 1);
    assert_eq!(out.order, vec![2, 0, 1]);
}

#[test]
fn context_cannot_make_blank_policy_passages_eligible_or_change_shortlisting() {
    let c = cands(&["", "same passage", "same passage", "tail"]);
    let context: Vec<String> = vec![
        "context for blank".into(),
        "first same context".into(),
        "second same context".into(),
        "tail context".into(),
    ];
    let mut p = pol();
    p.verbatim = false;
    p.shortlist_m = 2;
    p.sl_kind = "dense".into();
    let spy = ContextSpy {
        expected: vec![context[1].clone(), context[2].clone()],
        calls: std::cell::Cell::new(0),
    };
    let out = serve_order_with_model_texts(&spy, &p, "qqq rrr", &c, Some(&context));
    assert_eq!(out.forwards, 2);
    assert_eq!(spy.calls.get(), 1);
}

#[test]
fn context_length_mismatch_is_refused_before_policy_or_model() {
    let c = cands(&["alpha beta gamma", "other"]);
    let out = serve_order_with_model_texts(
        &FailingModel("must not score"),
        &pol(),
        "alpha beta gamma",
        &c,
        Some(&["context".into()]),
    );
    assert_eq!(out.outcome, "invalid_model_documents");
    assert_eq!(out.order, vec![0, 1]);
    assert_eq!(out.forwards, 0);
}
