//!
//! Protocol (unchanged):
//!   client: "R\t<query>\n" then "<id>\t<text>\n" lines then "END\n"
//!   server: "<id>\t<score>\n" lines (monotone 1000-rank, encoding the final order) then "END\n"
//! Policy (unchanged, env-tunable like the Python service):
//!   VERBATIM-KEEP (RERANK_VERBATIM=1): pool #1 covers all query content tokens -> identity order, no model call;
//!   MARGIN GUARD  (RERANK_GUARD_T=1.5): pool #1 keeps rank 1 unless the best challenger beats it by > t;
//!   texts cut to 1500 chars, pool cap RERANK_POOL_CAP=10; any error -> identity order (fail-open).
//! Extra commands (additive, for the Resident seat and for receipts):
//!   "M\t<query>\n" + lines + "END\n"  -> "<id>\t<raw margin>\n" ... "END\n" in pool order (no policy);
//!   "PING\n" -> "PONG kalm-native <precision>\n".
//! One forward at a time (mutex): concurrent requests queue; the caller's DeadlineRunner bounds waiting.
use crate::kalm::{guarded_order, verbatim_keep, Kalm};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub struct Policy {
    pub guard_t: f32,
    pub verbatim: bool,
    pub pool_cap: usize,
    /// "M" command (raw margins; ALIVE3 seat contract): pool cap and per-doc char cut. ALIVE3 used 48 / 1200.
    pub m_cap: usize,
    pub m_chars: usize,
}
impl Policy {
    pub fn from_env() -> Self {
        let num = |k: &str, d: usize| {
            std::env::var(k)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(d)
        };
        Self {
            guard_t: std::env::var("RERANK_GUARD_T")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1.5),
            verbatim: std::env::var("RERANK_VERBATIM")
                .map(|s| s == "1")
                .unwrap_or(true),
            pool_cap: num("RERANK_POOL_CAP", 10),
            m_cap: num("KALM_M_CAP", 48),
            m_chars: num("KALM_M_CHARS", 1200),
        }
    }
    pub fn live_default() -> Self {
        Self {
            guard_t: 1.5,
            verbatim: true,
            pool_cap: 10,
            m_cap: 48,
            m_chars: 1200,
        }
    }
}

/// The final order the Python service would produce for this pool (pool index 0 = engine #1).
pub fn policy_order(
    model: &Kalm,
    pol: &Policy,
    q: &str,
    texts: &[String],
) -> (Vec<usize>, &'static str) {
    let n = texts.len();
    let ident: Vec<usize> = (0..n).collect();
    if pol.verbatim && n > 0 && verbatim_keep(q, &texts[0]) {
        return (ident, "verbatim");
    }
    let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
    match model.score_pool(q, &refs) {
        Ok(m) => (guarded_order(&m, pol.guard_t), "model"),
        Err(e) => {
            eprintln!("[kalm-native] fail-open: {e}");
            (ident, "fail-open")
        }
    }
}

fn handle(conn: TcpStream, model: &Kalm, lock: &Mutex<()>, pol: &Policy) -> std::io::Result<()> {
    let mut rd = BufReader::new(conn.try_clone()?);
    let mut w = std::io::BufWriter::new(conn);
    let mut head = String::new();
    rd.read_line(&mut head)?;
    if head.trim_end() == "PING" {
        writeln!(w, "PONG kalm-native {:?}", model.precision)?;
        return w.flush();
    }
    let (mode, q) = if let Some(q) = head.strip_prefix("R\t") {
        ('R', q.trim_end_matches('\n').to_string())
    } else if let Some(q) = head.strip_prefix("M\t") {
        ('M', q.trim_end_matches('\n').to_string())
    } else {
        w.write_all(b"END\n")?;
        return w.flush();
    };
    let (cap, chars) = if mode == 'M' {
        (pol.m_cap, pol.m_chars)
    } else {
        (pol.pool_cap, 1500)
    };
    let mut cands: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        if rd.read_line(&mut line)? == 0 || line.starts_with("END") {
            break;
        }
        let line = line.trim_end_matches('\n');
        if let Some((id, text)) = line.split_once('\t') {
            cands.push((id.to_string(), text.chars().take(chars).collect()));
        }
    }
    if cands.is_empty() {
        w.write_all(b"END\n")?;
        return w.flush();
    }
    cands.truncate(cap);
    let texts: Vec<String> = cands.iter().map(|c| c.1.clone()).collect();
    let t0 = Instant::now();
    if mode == 'M' {
        let refs: Vec<&str> = texts.iter().map(|s| s.as_str()).collect();
        let res = {
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            model.score_pool(&q, &refs)
        };
        match res {
            Ok(m) => {
                for (c, s) in cands.iter().zip(m) {
                    writeln!(w, "{}\t{:.4}", c.0, s)?;
                }
            }
            Err(e) => eprintln!("[kalm-native] M error: {e}"),
        }
        eprintln!(
            "[kalm-native] M n={} {:.0} ms",
            cands.len(),
            t0.elapsed().as_secs_f64() * 1e3
        );
    } else {
        let (order, how) = {
            let _g = lock.lock().unwrap_or_else(|p| p.into_inner());
            policy_order(model, pol, &q, &texts)
        };
        for (rank, idx) in order.iter().enumerate() {
            writeln!(w, "{}\t{:.4}", cands[*idx].0, 1000.0 - rank as f64)?;
        }
        eprintln!(
            "[kalm-native] {how} n={} {:.0} ms",
            cands.len(),
            t0.elapsed().as_secs_f64() * 1e3
        );
    }
    w.write_all(b"END\n")?;
    w.flush()
}

pub fn serve(model: Kalm, addr: &str, pol: Policy) -> anyhow::Result<()> {
    if !(addr.starts_with("127.0.0.1:") || addr.starts_with("localhost:")) {
        anyhow::bail!("loopback only: refusing to bind {addr}");
    }
    let srv = TcpListener::bind(addr)?;
    eprintln!(
        "[kalm-native] serving {addr} (guard_t={} verbatim={} pool={} precision={:?})",
        pol.guard_t, pol.verbatim, pol.pool_cap, model.precision
    );
    let model = Arc::new(model);
    let lock = Arc::new(Mutex::new(()));
    let pol = Arc::new(pol);
    for c in srv.incoming() {
        let Ok(c) = c else { continue };
        let (m, l, p) = (model.clone(), lock.clone(), pol.clone());
        std::thread::spawn(move || {
            if let Err(e) = handle(c, &m, &l, &p) {
                eprintln!("[kalm-native] conn error: {e}");
            }
        });
    }
    Ok(())
}
