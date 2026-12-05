//! In-process C ABI for the shim. Python: `ctypes.CDLL("libkalm.so")`; see py/kalm_native.py. All
//! functions are fail-safe: a non-zero return (or NULL handle) means "fall back to engine order",
//! which is exactly the shim's existing fail-open contract.
//!
//!   void*  kalm_load(const char* model_dir_or_null, const char* precision /* "f32"|"f16"|"q8" */);
//!   int    kalm_score_pool(void* h, const char* query, const char* const* docs, size_t n, float* out_margins);
//!   int    kalm_set_cache(void* h, size_t cap);
//!   void   kalm_free(void* h);
//! Thread-safety: scoring takes `&Kalm` (no interior mutation except the cache mutex), so concurrent calls are safe;
//! the shim's own lock still serialises them, which is what we want on a shared CPU.
use crate::kalm::{Kalm, Precision};
use std::ffi::{c_char, c_int, CStr};
use std::path::PathBuf;

fn cstr<'a>(p: *const c_char) -> Option<&'a str> {
    if p.is_null() {
        return None;
    }
    unsafe { CStr::from_ptr(p) }.to_str().ok()
}

#[no_mangle]
pub extern "C" fn kalm_load(dir: *const c_char, precision: *const c_char) -> *mut Kalm {
    let r = std::panic::catch_unwind(|| -> anyhow::Result<Kalm> {
        let prec = Precision::parse(cstr(precision).unwrap_or("f32"))?;
        let d = cstr(dir)
            .map(PathBuf::from)
            .unwrap_or_else(Kalm::default_dir);
        Kalm::load(&d, prec)
    });
    match r {
        Ok(Ok(k)) => Box::into_raw(Box::new(k)),
        Ok(Err(e)) => {
            eprintln!("[kalm-native] load failed: {e:#}");
            std::ptr::null_mut()
        }
        Err(_) => {
            eprintln!("[kalm-native] load panicked");
            std::ptr::null_mut()
        }
    }
}

/// Writes n yes-no margins (input order). Returns 0 on success, -1 bad args, -2 scoring error, -3 panic, -4 non-finite margin.
#[no_mangle]
pub extern "C" fn kalm_score_pool(
    h: *const Kalm,
    query: *const c_char,
    docs: *const *const c_char,
    n: usize,
    out: *mut f32,
) -> c_int {
    if h.is_null() || out.is_null() || (n > 0 && docs.is_null()) {
        return -1;
    }
    let Some(q) = cstr(query) else { return -1 };
    let mut ds: Vec<&str> = Vec::with_capacity(n);
    for i in 0..n {
        match cstr(unsafe { *docs.add(i) }) {
            Some(s) => ds.push(s),
            None => return -1,
        }
    }
    let k = unsafe { &*h };
    // test-only fault injection, off unless KALM_TEST_FAULT is set (proves every error path fails open)
    let fault = std::env::var("KALM_TEST_FAULT").ok();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        || -> anyhow::Result<Vec<f32>> {
            match fault.as_deref() {
                Some("panic") => panic!("injected"),
                Some("err") => anyhow::bail!("injected error"),
                Some("nan") => return Ok(vec![f32::NAN; ds.len()]),
                _ => {}
            }
            k.score_pool(q, &ds)
        },
    )) {
        Ok(Ok(m)) if m.len() == n && m.iter().any(|x| !x.is_finite()) => {
            eprintln!("[kalm-native] non-finite margin");
            -4
        }
        Ok(Ok(m)) if m.len() == n => {
            unsafe { std::ptr::copy_nonoverlapping(m.as_ptr(), out, n) };
            0
        }
        Ok(Ok(_)) => -2,
        Ok(Err(e)) => {
            eprintln!("[kalm-native] score failed: {e:#}");
            -2
        }
        Err(_) => -3,
    }
}

#[no_mangle]
pub extern "C" fn kalm_set_cache(h: *mut Kalm, cap: usize) -> c_int {
    if h.is_null() {
        return -1;
    }
    unsafe { &mut *h }.set_cache(cap);
    0
}

/// Encoder-cache counters. Returns 0 and fills hits/misses, or -1 if the cache is off / handle NULL.
#[no_mangle]
pub extern "C" fn kalm_cache_stats(h: *const Kalm, hits: *mut u64, misses: *mut u64) -> c_int {
    if h.is_null() || hits.is_null() || misses.is_null() {
        return -1;
    }
    match unsafe { &*h }.cache_stats() {
        Some((a, b)) => {
            unsafe {
                *hits = a;
                *misses = b;
            }
            0
        }
        None => -1,
    }
}

#[no_mangle]
pub extern "C" fn kalm_free(h: *mut Kalm) {
    if !h.is_null() {
        drop(unsafe { Box::from_raw(h) });
    }
}
