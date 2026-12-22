//! channels.rs — the fleet channel fabric, INSIDE the engine (monolith law).
//!
//! + "all bots should know what each other are telling about like a big group
//! chat so everyone is on the same page"). TaskTalk's inbox model is POLL:
//! a message sits unread until the recipient happens to start a turn. The
//! wake-DM fixes urgency but not shared context. Channels are the shared
//! page: append-only JSONL, one file per channel, engine-assigned seq,
//! cursor reads. `tell` posts here; the inbox-hook injects unread lines at
//! every turn start; the APK reads the same API. No new daemon, no second
//! store — if this file is deleted the history is still plain JSONL on disk.
//!
//! CONCURRENCY: one Mutex per channel name (lazily created under a registry
//! lock). Append + seq assignment happen under that mutex, so seq is dense
//! and monotonic per channel. The ENGINE is the single writer; readers can
//! tail the files independently if they ever need to.
//!
//! RECOVERY: seq counter re-inits from the last line's seq at first touch of
//! a channel after boot, so a restart never reissues a seq. A torn final
//! line (crash mid-append) is tolerated on read: it is dropped and the next
//! append overwrites it (append path truncates to the last newline first).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_TEXT: usize = 8 * 1024; // chat lines are small; long receipts belong in the store
const MAX_CHANNEL: usize = 32;

fn now_iso() -> String {
    // RFC3339 UTC, second precision — enough ordering glue; seq is the real order.
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // civil-from-days (Howard Hinnant's algorithm, compact form)
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub struct Channels {
    root: PathBuf,
    // Arc per channel: cloned out under the registry lock, then locked
    // WITHOUT holding the registry lock. Entries are never removed.
    locks: Mutex<HashMap<String, std::sync::Arc<Mutex<u64>>>>, // channel -> last seq
}

fn valid_channel(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CHANNEL
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn ensure_non_symlink_dir(dir: &std::path::Path) -> std::io::Result<()> {
    crate::http_auth::ensure_dir_no_symlink_ancestors(dir, false)
}

impl Channels {
    pub fn open(root: PathBuf) -> std::io::Result<Self> {
        ensure_non_symlink_dir(&root)?;
        Ok(Self {
            root,
            locks: Mutex::new(HashMap::new()),
        })
    }

    fn path(&self, channel: &str) -> PathBuf {
        self.root.join(format!("{channel}.jsonl"))
    }

    fn open_channel_readonly(path: &std::path::Path) -> std::io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let f = opts.open(path)?;
        if !f.metadata()?.file_type().is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "channel path is not a regular file",
            ));
        }
        Ok(f)
    }

    /// Last complete line's seq, tolerating a torn or non-UTF-8 tail. Returns (last_seq, truncate_at).
    fn scan_tail(path: &std::path::Path) -> std::io::Result<(u64, Option<u64>)> {
        use std::io::Read;
        const MAX_CHANNEL_LINE_BYTES: u64 = 4 * 1024 * 1024;
        let f = Self::open_channel_readonly(path)?;
        let mut f = BufReader::new(f);
        let mut last_seq: u64 = 0;
        let mut last_good_end: u64 = 0;
        let mut pos: u64 = 0;
        let mut raw = Vec::new();
        loop {
            raw.clear();
            let n = f
                .by_ref()
                .take(MAX_CHANNEL_LINE_BYTES.saturating_add(1))
                .read_until(b'\n', &mut raw)?;
            if n == 0 {
                // EOF: if bytes exist past the last good newline, the tail is torn.
                let torn = if pos > last_good_end {
                    Some(last_good_end)
                } else {
                    None
                };
                return Ok((last_seq, torn));
            }
            if raw.len() as u64 > MAX_CHANNEL_LINE_BYTES {
                return Ok((last_seq, Some(last_good_end)));
            }
            if raw.ends_with(b"\n") {
                if let Ok(line) = std::str::from_utf8(&raw) {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                        if let Some(s) = v.get("seq").and_then(|x| x.as_u64()) {
                            last_seq = s;
                        }
                        last_good_end = pos.saturating_add(n as u64);
                    }
                }
            }
            pos = pos.saturating_add(n as u64);
        }
    }

    fn counter_arc(&self, channel: &str) -> std::sync::Arc<Mutex<u64>> {
        // Registry lock held only long enough to clone the Arc. The per-
        // channel counter is created once (init = last seq on disk, so a
        // restart never reissues a seq) and never removed. Poison-proof.
        let mut map = self.locks.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(channel.to_string())
            .or_insert_with(|| {
                let init = Self::scan_tail(&self.path(channel))
                    .map(|(s, _)| s)
                    .unwrap_or(0);
                std::sync::Arc::new(Mutex::new(init))
            })
            .clone()
    }

    /// Append one line. Returns its seq.
    pub fn post(&self, channel: &str, from: &str, text: &str, kind: &str) -> Result<u64, String> {
        if !valid_channel(channel) {
            return Err("bad channel name (lowercase/digits/-, max 32)".into());
        }
        let from = from.trim();
        if from.is_empty()
            || from.len() > 24
            || !from
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("bad from (alphanumeric/-/_, max 24)".into());
        }
        if !matches!(kind, "chat" | "fact" | "receipt" | "alert") {
            return Err("kind must be chat|fact|receipt|alert".into());
        }
        let text = text.trim();
        if text.is_empty() || text.len() > MAX_TEXT {
            return Err(format!("text must be 1..{MAX_TEXT} bytes"));
        }
        let ctr = self.counter_arc(channel);
        let mut ctr = ctr.lock().unwrap_or_else(|e| e.into_inner());
        ensure_non_symlink_dir(&self.root).map_err(|e| format!("channel root: {e}"))?;
        let path = self.path(channel);
        // Torn-tail repair: truncate to the last good newline before appending.
        if let Ok((_, Some(cut))) = Self::scan_tail(&path) {
            let mut trunc_opts = OpenOptions::new();
            trunc_opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                trunc_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let _ = trunc_opts.open(&path).and_then(|f| {
                if f.metadata()?.file_type().is_file() {
                    f.set_len(cut)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "channel path is not a regular file",
                    ))
                }
            });
        }
        let seq = ctr
            .checked_add(1)
            .ok_or_else(|| "channel seq overflow".to_string())?;
        let line = serde_json::json!({
            "seq": seq, "at": now_iso(), "from": from, "kind": kind, "text": text,
        });
        let mut app_opts = OpenOptions::new();
        app_opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            app_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut f = app_opts
            .open(&path)
            .map_err(|e| format!("open channel file: {e}"))?;
        if !f
            .metadata()
            .map_err(|e| format!("stat channel file: {e}"))?
            .file_type()
            .is_file()
        {
            return Err("channel path is not a regular file".into());
        }
        serde_json::to_writer(&mut f, &line).map_err(|e| format!("encode line: {e}"))?;
        f.write_all(b"\n").map_err(|e| format!("append: {e}"))?;
        f.sync_data().ok(); // best-effort durability; JSONL is the record
        *ctr = seq;
        Ok(seq)
    }

    /// Read lines with seq > since, oldest first, at most `limit`.
    pub fn read(
        &self,
        channel: &str,
        since: u64,
        limit: usize,
    ) -> Result<(Vec<serde_json::Value>, u64), String> {
        use std::io::Read;
        const MAX_CHANNEL_LINE_BYTES: u64 = 4 * 1024 * 1024;
        if !valid_channel(channel) {
            return Err("bad channel name".into());
        }
        ensure_non_symlink_dir(&self.root).map_err(|e| format!("channel root: {e}"))?;
        let path = self.path(channel);
        let f = match Self::open_channel_readonly(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
            Err(e) => return Err(e.to_string()),
        };
        let mut r = BufReader::new(f);
        let mut out = Vec::new();
        let mut latest = 0;
        let mut raw = Vec::new();
        loop {
            raw.clear();
            let n = match r
                .by_ref()
                .take(MAX_CHANNEL_LINE_BYTES.saturating_add(1))
                .read_until(b'\n', &mut raw)
            {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 || raw.len() as u64 > MAX_CHANNEL_LINE_BYTES {
                break;
            }
            if !raw.ends_with(b"\n") {
                break; // torn tail: stop, it will be repaired on next post
            }
            let Ok(line) = std::str::from_utf8(&raw) else {
                break; // torn/non-UTF-8 tail: stop, same as BufReader::lines()
            };
            let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let seq = v.get("seq").and_then(|x| x.as_u64()).unwrap_or(0);
            if seq > latest {
                latest = seq;
            }
            if seq > since && out.len() < limit {
                out.push(v);
            }
        }
        Ok((out, latest))
    }

    /// All channels with their latest seq.
    pub fn list(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(&self.root) {
            for e in rd.flatten() {
                let name = e.file_name().to_string_lossy().into_owned();
                let Some(ch) = name.strip_suffix(".jsonl") else {
                    continue;
                };
                if !valid_channel(ch) {
                    continue;
                }
                let (last, torn) = Self::scan_tail(&e.path()).unwrap_or((0, None));
                out.push(serde_json::json!({
                    "channel": ch, "latest": last,
                    "torn_tail": torn.is_some(),
                }));
            }
        }
        out.sort_by(|a, b| a["channel"].as_str().cmp(&b["channel"].as_str()));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        // UNIQUE per test: cargo runs lib tests in parallel threads and std::process::id() is the
        // SAME for both — a shared dir made the two channel tests collide on one file.
        let d = std::env::temp_dir().join(format!("chtest-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn post_read_cursor_and_seq_recovery() {
        let root = tmp("main");
        let ch = Channels::open(root.clone()).unwrap();
        let s1 = ch.post("fleet", "agent1", "hello", "chat").unwrap();
        let s2 = ch.post("fleet", "bot2", "hi", "chat").unwrap();
        assert_eq!((s1, s2), (1, 2));
        let (lines, latest) = ch.read("fleet", 0, 10).unwrap();
        assert_eq!((lines.len(), latest), (2, 2));
        let (lines, _) = ch.read("fleet", 1, 10).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["from"], "bot2");
        // fresh instance recovers seq from disk (no reissue after restart)
        let ch2 = Channels::open(root.clone()).unwrap();
        assert_eq!(ch2.post("fleet", "unit-3", "again", "chat").unwrap(), 3);
        // validation
        assert!(ch.post("FLEET", "x", "y", "chat").is_err());
        assert!(ch.post("fleet", "x", "", "chat").is_err());
        assert!(ch
            .post("fleet", "x", &"z".repeat(MAX_TEXT + 1), "chat")
            .is_err());
        assert!(ch.post("fleet", "x", "ok", "gossip").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn torn_tail_is_repaired_on_next_post() {
        let root = tmp("torn");
        let ch = Channels::open(root.clone()).unwrap();
        ch.post("fleet", "agent1", "one", "chat").unwrap();
        // simulate crash mid-append: half a line
        let p = root.join("fleet.jsonl");
        let mut f = OpenOptions::new().append(true).open(&p).unwrap();
        write!(f, "{{\"seq\":2,\"at\":\"x").unwrap();
        drop(f);
        let (lines, _) = ch.read("fleet", 0, 10).unwrap();
        assert_eq!(lines.len(), 1, "torn tail must not surface");
        assert_eq!(ch.post("fleet", "bot2", "two", "chat").unwrap(), 2);
        let (lines, latest) = ch.read("fleet", 0, 10).unwrap();
        assert_eq!((lines.len() as u64, latest), (2, 2));
        let _ = std::fs::remove_dir_all(&root);
    }
}
