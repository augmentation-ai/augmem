#!/usr/bin/env bash
# Cumulative Wave-1 hardening gate runner for AugMem.
# Runs strictly offline with CPU courtesy (nice -n 19 ionice -c3, CARGO_BUILD_JOBS=2).
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
export CARGO_BUILD_JOBS=2
export CARGO_INCREMENTAL=0
export CARGO_NET_OFFLINE=true
export HOME="${AUG_HOME:-${HOME:-/tmp}}"

PASS_SUITES=0
FAIL_SUITES=0
TOTAL_CHECKS=0

run_cargo_suite() {
  local label="$1"
  local crate_dir="$2"
  shift 2
  local log
  log="$(mktemp "${TMPDIR:-/tmp}/augmem-hw1-gate.XXXXXX")"
  if (cd "$crate_dir" && nice -n 19 ionice -c3 cargo test --offline --locked "$@" -- --nocapture) >"$log" 2>&1; then
    local passed prop_checks
    passed="$(awk '/test result: ok\./{for(i=1;i<=NF;i++) if($i=="passed;") s+=$(i-1)} END{print s+0}' "$log")"
    prop_checks="$(awk -F= '/AUG(MEM|VAULT)_HW[0-9]+_PROPFUZZ_CHECKS=/{s+=$2} END{print s+0}' "$log")"
    if [[ "$passed" -le 0 ]]; then
      echo "FAIL suite=$label tests=0" >&2
      tail -n 30 "$log" >&2 || true
      FAIL_SUITES=$((FAIL_SUITES + 1))
    else
      echo "PASS suite=$label tests=$passed propfuzz=$prop_checks"
      PASS_SUITES=$((PASS_SUITES + 1))
      TOTAL_CHECKS=$((TOTAL_CHECKS + passed + prop_checks))
    fi
  else
    echo "FAIL suite=$label"
    tail -n 30 "$log" >&2 || true
    FAIL_SUITES=$((FAIL_SUITES + 1))
  fi
  rm -f "$log"
}

run_cargo_suite "augvault_full" "$ROOT/augvault"
run_cargo_suite "engine_hw1" "$ROOT/engine" --test helium_hardening_w1
run_cargo_suite "engine_hw2" "$ROOT/engine" --test helium_hardening_w2
run_cargo_suite "engine_hw3" "$ROOT/engine" --test helium_hardening_w3
run_cargo_suite "engine_hw4" "$ROOT/engine" --test helium_hardening_w4
run_cargo_suite "engine_hw5" "$ROOT/engine" --test helium_hardening_w5
run_cargo_suite "engine_hw6" "$ROOT/engine" --test helium_hardening_w6
run_cargo_suite "engine_hw7" "$ROOT/engine" --test helium_hardening_w7
run_cargo_suite "engine_hw8" "$ROOT/engine" --test helium_hardening_w8
run_cargo_suite "engine_hw9" "$ROOT/engine" --test helium_hardening_w9
run_cargo_suite "engine_hw10" "$ROOT/engine" --test helium_hardening_w10
run_cargo_suite "engine_hw11" "$ROOT/engine" --test helium_hardening_w11
run_cargo_suite "engine_hw12" "$ROOT/engine" --test helium_hardening_w12
run_cargo_suite "engine_hw13" "$ROOT/engine" --test helium_hardening_w13
run_cargo_suite "engine_hw14" "$ROOT/engine" --test helium_hardening_w14
run_cargo_suite "engine_hw15" "$ROOT/engine" --test helium_hardening_w15
run_cargo_suite "engine_hw16" "$ROOT/engine" --test helium_hardening_w16
run_cargo_suite "engine_hw17" "$ROOT/engine" --test helium_hardening_w17
run_cargo_suite "engine_hw18" "$ROOT/engine" --test helium_hardening_w18
run_cargo_suite "engine_hw_suite" "$ROOT/engine" --test helium_hardening_suite
run_cargo_suite "engine_mcp_concurrent" "$ROOT/engine" --test mcp_concurrent_clients
run_cargo_suite "engine_mcp_ctx_project" "$ROOT/engine" --test mcp_context_project_id_e2e
run_cargo_suite "engine_mcp_query_scope" "$ROOT/engine" --test mcp_query_scope_filter_e2e
run_cargo_suite "engine_mcp_public_wording" "$ROOT/engine" --test mcp_public_wording_e2e
run_cargo_suite "engine_mcp_skills_prompts" "$ROOT/engine" --test mcp_skills_prompts
run_cargo_suite "engine_mcp_vault_use_glue" "$ROOT/engine" --test mcp_vault_use_glue
run_cargo_suite "engine_lib_mcp_rrf" "$ROOT/engine" --lib -- mcp:: hybrid_budget_legacy partial_slice build_lanes ident_split
run_cargo_suite "engine_lib_hw2_storage_crypto_gov" "$ROOT/engine" --lib -- augmemdb::tests crypto::tests governance::tests edges::tests::
run_cargo_suite "engine_lib_hw3_http_fresh" "$ROOT/engine" --lib -- http_auth::tests http_guard::tests fresh::tests srs_prior::tests lane_clause::tests
run_cargo_suite "engine_lib_hw4_temporal_variant_calc" "$ROOT/engine" --lib -- lanes_temporal::tests lane_variant::tests scripted_tools::st_tests encode::tests
run_cargo_suite "engine_lib_hw5_organize_context" "$ROOT/engine" --lib -- organize_backfill::tests context::tests
# Combined again in W11 after FlockGuard unlocks OFD flock explicitly in Drop.
run_cargo_suite "engine_lib_hw6_client_reach_vault" "$ROOT/engine" --lib -- client_init::tests reach::tests turn_context::tests
run_cargo_suite "engine_lib_hw7_hv_skills_supersede" "$ROOT/engine" --lib -- hv::tests skills::tests supersede::tests
run_cargo_suite "engine_lib_hw8_st_tools_stats" "$ROOT/engine" --lib -- scripted_tools::tools::stats::tests
run_cargo_suite "engine_lib_hw9_labcal" "$ROOT/engine" --lib -- judge::tests lab_recall_tests lab_doc_text_tests
run_cargo_suite "engine_lib_hw10_sidecars" "$ROOT/engine" --lib -- ann::tests lane_prior::tests lane_kuramoto::tests
run_cargo_suite "engine_lib_hw11_augmemdb" "$ROOT/engine" --lib -- augmemdb::owner_only_perm_tests::hw11_
run_cargo_suite "engine_lib_hw13_wire" "$ROOT/engine" --lib -- hw13_01
run_cargo_suite "engine_lib_hw14_tags_wire" "$ROOT/engine" --lib -- hw14_
run_cargo_suite "engine_bin_hw29_mods" "$ROOT/engine" --bin augmem -- mods::hw29_tests
run_cargo_suite "engine_lib_hw41_io_safety" "$ROOT/engine" --lib -- vault_export::tests vault_import::tests channels::tests keychain::tests shadow::tests
run_cargo_suite "engine_lib_hw42_auth_inventory_twin" "$ROOT/engine" --lib -- http_auth::tests inventory::tests twincensus::tests
run_cargo_suite "engine_lib_hw43_acl_conn_ship" "$ROOT/engine" --lib -- acl::tests conn_guard_tests::tests http_guard_tests::tests ship::tests scripted_tools::tools::jail::tests
run_cargo_suite "engine_lib_hw44_store_durability" "$ROOT/engine" --lib -- augmemdb_aead_tests:: augmemdb_durability_tests:: store_durability_tests:: wiki_sync::tests
run_cargo_suite "engine_lib_hw45_index_ingest_nav" "$ROOT/engine" --lib -- index::tests ingest::tests navigation::tests resolve::tests
run_cargo_suite "engine_lib_hw46_envelope_lineage_tags" "$ROOT/engine" --lib -- envelope::tests evidence::tests lineage::tests memory_record::tests tagsfiles::tests
run_cargo_suite "engine_lib_hw47_store_owner_st" "$ROOT/engine" --lib -- store::tests scripted_tools::registry::tests scripted_tools::st_usage::tests scripted_tools::tools::kev::tests owner::tests
run_cargo_suite "engine_lib_hw48_consolidation_topology" "$ROOT/engine" --lib -- consolidation::tests topology::tests
run_cargo_suite "engine_lib_hw49_propose_provenance" "$ROOT/engine" --lib -- propose::tests provenance_tests::tests
run_cargo_suite "engine_lib_hw50_rc_savereply" "$ROOT/engine" --lib -- rc_tests:: save_reply_tests::
run_cargo_suite "engine_lib_hw51_partial_variant_rm3" "$ROOT/engine" --lib -- partial_slice::tests lane_variant::tests rm3_ctx::tests
run_cargo_suite "engine_lib_hw52_verify_deadline_lanes" "$ROOT/engine" --lib -- verify::tests context_deadline::tests lanes_f2f3::f2f3_tests build_lanes::s134_tests build_lanes::dedup_tests
run_cargo_suite "engine_lib_hw53_v3_eval_knowledge" "$ROOT/engine" --lib -- v3::
run_cargo_suite "engine_lib_hw54_session_coherence_chunk" "$ROOT/engine" --lib -- session_trail::tests source_date_overlay::tests coherence::tests chunk::tests chunk::source_metadata_regression_tests
run_cargo_suite "engine_lib_hw55_evidence_finding_tools" "$ROOT/engine" --lib -- evidence::delivery_consistency_tests scripted_tools::st_finding::tests
run_cargo_suite "engine_lib_hw56_rng_forge_mods" "$ROOT/engine" --lib -- scripted_tools::tools::rng::tests scripted_tools::tools::forge::tests mods::tests
run_cargo_suite "engine_lib_hw57_scripted_mod_and_nav_bounds" "$ROOT/engine" --lib -- scripted_tools::tests navigation::registry_bounds_tests

echo "AUGMEM_HARDENING_TOTAL pass=$PASS_SUITES fail=$FAIL_SUITES checks=$TOTAL_CHECKS"
test "$FAIL_SUITES" -eq 0
