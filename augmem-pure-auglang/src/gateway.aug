module gateway
import std.http

# Offline AugMem. Only the transaction boundary performs stateful I/O.
# Vector codec and feature projection adapted from the v200 neural index.
fn is_alnum_ascii(b: Int) -> Bool effect[Pure]
  if b >= 48 && b <= 57
    return true
  end
  if b >= 65 && b <= 90
    return true
  end
  if b >= 97 && b <= 122
    return true
  end
  return false
end

fn lower_byte(b: Int) -> Int effect[Pure]
  if b >= 65 && b <= 90
    return b + 32
  end
  return b
end

fn hex_nibble(b: Int) -> Int effect[Pure]
  if b >= 48 && b <= 57
    return b - 48
  end
  if b >= 97 && b <= 102
    return b - 87
  end
  if b >= 65 && b <= 70
    return b - 55
  end
  return 0
end

fn hex_char(n: Int) -> Str effect[Pure]
  return str_slice("0123456789abcdef", n, n + 1)
end

fn byte_to_hex(v: Int) -> Str effect[Pure]
  let mut c = v
  if c < 0
    c = 0
  end
  if c > 255
    c = 255
  end
  return str_concat(hex_char(c / 16), hex_char(c % 16))
end

fn fnv1a_slice(b: Bytes, start: Int, stop: Int) -> Int effect[Pure]
  let mut h = 2166136261
  let mut i = start
  while i < stop
    let c = lower_byte(b[i])
    h = (h ^ c) * 16777619
    h = h % 2147483647
    if h < 0
      h = -h
    end
    i = i + 1
  end
  return h
end

fn hash_embed_16(text: Str) -> List[Int] effect[Pure]
  let b = utf8_bytes(text)
  let n = len(b)
  let mut d0 = 0
  let mut d1 = 0
  let mut d2 = 0
  let mut d3 = 0
  let mut d4 = 0
  let mut d5 = 0
  let mut d6 = 0
  let mut d7 = 0
  let mut d8 = 0
  let mut d9 = 0
  let mut d10 = 0
  let mut d11 = 0
  let mut d12 = 0
  let mut d13 = 0
  let mut d14 = 0
  let mut d15 = 0

  let mut i = 0
  while i < n
    while i < n && !is_alnum_ascii(b[i])
      i = i + 1
    end
    let start = i
    while i < n && is_alnum_ascii(b[i])
      i = i + 1
    end
    let tlen = i - start
    if tlen >= 2
      let h = fnv1a_slice(b, start, i)
      let slot = h % 16
      let mut sgn = 16
      if ((h / 16) % 2) == 1
        sgn = -16
      end
      if slot == 0
        d0 = d0 + sgn
      end
      if slot == 1
        d1 = d1 + sgn
      end
      if slot == 2
        d2 = d2 + sgn
      end
      if slot == 3
        d3 = d3 + sgn
      end
      if slot == 4
        d4 = d4 + sgn
      end
      if slot == 5
        d5 = d5 + sgn
      end
      if slot == 6
        d6 = d6 + sgn
      end
      if slot == 7
        d7 = d7 + sgn
      end
      if slot == 8
        d8 = d8 + sgn
      end
      if slot == 9
        d9 = d9 + sgn
      end
      if slot == 10
        d10 = d10 + sgn
      end
      if slot == 11
        d11 = d11 + sgn
      end
      if slot == 12
        d12 = d12 + sgn
      end
      if slot == 13
        d13 = d13 + sgn
      end
      if slot == 14
        d14 = d14 + sgn
      end
      if slot == 15
        d15 = d15 + sgn
      end
      # Secondary subword trigram contribution for robustness
      if tlen >= 3
        let h2 = fnv1a_slice(b, start, start + 3)
        let slot2 = h2 % 16
        let mut sgn2 = 8
        if ((h2 / 16) % 2) == 1
          sgn2 = -8
        end
        if slot2 == 0
          d0 = d0 + sgn2
        end
        if slot2 == 1
          d1 = d1 + sgn2
        end
        if slot2 == 2
          d2 = d2 + sgn2
        end
        if slot2 == 3
          d3 = d3 + sgn2
        end
        if slot2 == 4
          d4 = d4 + sgn2
        end
        if slot2 == 5
          d5 = d5 + sgn2
        end
        if slot2 == 6
          d6 = d6 + sgn2
        end
        if slot2 == 7
          d7 = d7 + sgn2
        end
        if slot2 == 8
          d8 = d8 + sgn2
        end
        if slot2 == 9
          d9 = d9 + sgn2
        end
        if slot2 == 10
          d10 = d10 + sgn2
        end
        if slot2 == 11
          d11 = d11 + sgn2
        end
        if slot2 == 12
          d12 = d12 + sgn2
        end
        if slot2 == 13
          d13 = d13 + sgn2
        end
        if slot2 == 14
          d14 = d14 + sgn2
        end
        if slot2 == 15
          d15 = d15 + sgn2
        end
      end
    end
  end

  let norm2 = d0 * d0 + d1 * d1 + d2 * d2 + d3 * d3 + d4 * d4 + d5 * d5 + d6 * d6 + d7 * d7 + d8 * d8 + d9 * d9 + d10 * d10 + d11 * d11 + d12 * d12 + d13 * d13 + d14 * d14 + d15 * d15
  let mut scale = 1.0
  if norm2 > 0
    scale = 120.0 / fsqrt(int_to_float(norm2))
  end
  let mut out: List[Int] = []
  out = list_push(out, float_to_int(int_to_float(d0) * scale))
  out = list_push(out, float_to_int(int_to_float(d1) * scale))
  out = list_push(out, float_to_int(int_to_float(d2) * scale))
  out = list_push(out, float_to_int(int_to_float(d3) * scale))
  out = list_push(out, float_to_int(int_to_float(d4) * scale))
  out = list_push(out, float_to_int(int_to_float(d5) * scale))
  out = list_push(out, float_to_int(int_to_float(d6) * scale))
  out = list_push(out, float_to_int(int_to_float(d7) * scale))
  out = list_push(out, float_to_int(int_to_float(d8) * scale))
  out = list_push(out, float_to_int(int_to_float(d9) * scale))
  out = list_push(out, float_to_int(int_to_float(d10) * scale))
  out = list_push(out, float_to_int(int_to_float(d11) * scale))
  out = list_push(out, float_to_int(int_to_float(d12) * scale))
  out = list_push(out, float_to_int(int_to_float(d13) * scale))
  out = list_push(out, float_to_int(int_to_float(d14) * scale))
  out = list_push(out, float_to_int(int_to_float(d15) * scale))
  return out
end

fn encode_vec_hex(v: List[Int]) -> Str effect[Pure]
  let mut s = ""
  let mut i = 0
  while i < 16
    let mut x = v[i]
    if x < -127
      x = -127
    end
    if x > 127
      x = 127
    end
    s = str_concat(s, byte_to_hex(x + 128))
    i = i + 1
  end
  return s
end

fn cat(a: Str, b: Str) -> Str effect[Pure]
  return str_concat(a, b)
end

fn pair(a: Str, b: Str) -> Str effect[Pure]
  return cat(a, cat("|", b))
end

fn either(s: Str, alt: Str) -> Str effect[Pure]
  if str_len(s) == 0
    return alt
  end
  return s
end


fn clean(s: Str) -> Bool effect[Pure]
  let b = utf8_bytes(s)
  let mut i = 0
  while i < len(b)
    if b[i] < 32 || b[i] > 126 || b[i] == 124
      return false
    end
    i = i + 1
  end
  return true
end

fn ident(s: Str) -> Bool effect[Pure]
  let b = utf8_bytes(s)
  if len(b) == 0 || len(b) > 128 || str_eq(s, ".") || str_contains(s, "..")
    return false
  end
  let mut i = 0
  while i < len(b)
    if !is_alnum_ascii(b[i]) && b[i] != 95 && b[i] != 45 && b[i] != 46
      return false
    end
    i = i + 1
  end
  return true
end

fn path_ok(s: Str) -> Bool effect[Pure]
  let b = utf8_bytes(s)
  if len(b) < 1 || len(b) > 3000
    return false
  end
  let mut i = 0
  if b[0] == 47
    i = 1
  end
  let mut lo = i
  while i <= len(b)
    if i == len(b) || b[i] == 47
      if !ident(str_slice(s, lo, i))
        return false
      end
      lo = i + 1
    end
    i = i + 1
  end
  return true
end

fn private_dir(p: Str) -> Bool effect[Io]
  if !str_starts_with(p, "/") || !path_ok(p) || !str_eq(fs_realpath(p), p)
    return false
  end
  let st = fs_lstat(p)
  return st[4] == 1 && st[1] % 512 == 448
end

fn regular(p: Str) -> Bool effect[Io]
  let st = fs_lstat(p)
  return st[3] == 1 && st[6] == 1 && st[5] == 0 && st[2] <= 33554432
end

fn field(s: Str, idx: Int) -> Str effect[Pure]
  let b = utf8_bytes(s)
  let mut start = 0
  let mut n = 0
  let mut i = 0
  while i <= len(b)
    if i == len(b) || b[i] == 124
      if n == idx
        return str_slice(s, start, i)
      end
      n = n + 1
      start = i + 1
    end
    i = i + 1
  end
  return ""
end

fn nat(s: Str) -> Int effect[Pure]
  let b = utf8_bytes(s)
  if len(b) == 0 || len(b) > 18
    return -1
  end
  let mut v = 0
  let mut i = 0
  while i < len(b)
    if b[i] < 48 || b[i] > 57
      return -1
    end
    v = v * 10 + b[i] - 48
    i = i + 1
  end
  return v
end

fn sha(s: Str) -> Str effect[Pure]
  return sha256_bytes(utf8_bytes(s))
end

fn lp(s: Str) -> Str effect[Pure]
  return cat(format_int(str_len(s)), cat(":", s))
end

# All fields including derived index columns, predecessor and ordinal are bound.
fn digest(prev: Str, seq: Int, row: Str) -> Str effect[Pure]
  let mut frame = cat("v2|", pair(lp(prev), lp(format_int(seq))))
  let b = utf8_bytes(row)
  let mut lo = 0
  let mut i = 0
  while i <= len(b)
    if i == len(b) || b[i] == 124
      frame = pair(frame, lp(str_slice(row, lo, i)))
      lo = i + 1
    end
    i = i + 1
  end
  return sha(frame)
end

# Binary frontier, most recent subtree first. Odd leaves are promoted.
fn push_leaf(stack: Str, prev_count: Int, leaf: Str) -> Str effect[Pure]
  let mut n = prev_count
  let mut node = sha(cat("leaf:", leaf))
  let mut i = 0
  while n % 2 == 1
    node = sha(cat("node:", cat(str_slice(stack, i, i + 64), node)))
    i = i + 64
    n = n / 2
  end
  return cat(node, str_slice(stack, i, str_len(stack)))
end

fn merkle(stack: Str) -> Str effect[Pure]
  let mut root = str_slice(stack, 0, 64)
  let mut i = 64
  while i < str_len(stack)
    root = sha(cat("node:", cat(str_slice(stack, i, i + 64), root)))
    i = i + 64
  end
  return root
end

fn words(s: Str) -> Str effect[Pure]
  let b = utf8_bytes(s)
  let mut out = " "
  let mut i = 0
  let mut word = false
  while i < len(b)
    if is_alnum_ascii(b[i])
      let c = lower_byte(b[i])
      if c >= 97
        out = cat(out, str_slice("abcdefghijklmnopqrstuvwxyz", c - 97, c - 96))
      else
        out = cat(out, str_slice(s, i, i + 1))
      end
      word = true
    else
      if word
        out = cat(out, " ")
        word = false
      end
    end
    i = i + 1
  end
  if word
    out = cat(out, " ")
  end
  return out
end

fn vec_ok(v: Str) -> Bool effect[Pure]
  if str_len(v) != 32
    return false
  end
  let mut i = 0
  while i < 32
    let c = str_byte(v, i)
    if !(c >= 48 && c <= 57) && !(c >= 97 && c <= 102)
      return false
    end
    i = i + 1
  end
  return true
end

fn vector(s: Str, supplied: Str) -> Str effect[Pure]
  if vec_ok(supplied)
    return supplied
  end
  return encode_vec_hex(hash_embed_16(s))
end

fn component(v: Str, i: Int) -> Int effect[Pure]
  return hex_nibble(str_byte(v, i)) * 16 + hex_nibble(str_byte(v, i + 1)) - 128
end

fn dot(a: Str, b: Str) -> Int effect[Pure]
  let mut i = 0
  let mut d = 0
  while i < 32
    d = d + component(a, i) * component(b, i)
    i = i + 2
  end
  return d
end

fn route(typ: Str) -> Str effect[Pure]
  if str_eq(typ, "event") || str_eq(typ, "episodic")
    return "episodic"
  end
  if str_eq(typ, "procedure") || str_eq(typ, "procedural")
    return "procedural"
  end
  if str_eq(typ, "task") || str_eq(typ, "working") || str_eq(typ, "status")
    return "working"
  end
  return "semantic"
end

# 59-bit character trigram filter. Confirm every possible hit in the token stream.
fn bit_for(b: Bytes, i: Int) -> Int effect[Pure]
  let pos = (b[i] * 961 + b[i + 1] * 31 + b[i + 2]) % 59
  let mut val = 1
  let mut j = 0
  while j < pos
    val = val * 2
    j = j + 1
  end
  return val
end

fn grams(s: Str) -> Int effect[Pure]
  let b = utf8_bytes(s)
  let mut mask = 0
  let mut i = 1
  while i + 3 < len(b)
    mask = mask | bit_for(b, i)
    i = i + 1
  end
  return mask
end

fn columns(row: Str) -> Str effect[Pure]
  let w = words(decode_note(field(row, 6)))
  let v = vector(w, field(row, 7))
  return pair(route(field(row, 3)), pair(w, pair(format_int(grams(w)), v)))
end

fn indexed(row: Str) -> Str effect[Pure]
  return pair(row, columns(row))
end
fn fsqrt(x: Float) -> Float effect[Pure]
  if x <= 0.0
    return 0.0
  end
  let mut g = x
  if g > 1.0
    g = x * 0.5
  end
  if g < 1.0
    g = 1.0
  end
  let mut k = 0
  while k < 20
    g = 0.5 * (g + x / g)
    k = k + 1
  end
  return g
end

fn next_line(b: Bytes, i: Int) -> Int effect[Pure]
  let mut j = i
  while j < len(b) && b[j] != 10
    j = j + 1
  end
  return j
end


fn valid_row(r: Str) -> Bool effect[Pure]
  let kind = field(r, 0)
  let id = field(r, 1)
  let ns = field(r, 2)
  let typ = field(r, 3)
  let ts = field(r, 4)
  let key = field(r, 5)
  let content = field(r, 6)
  let v = field(r, 7)
  if !ident(id) || !path_ok(ns) || str_starts_with(ns, "/") || !ident(typ) || !ident(either(key, "x"))
    return false
  end
  if nat(ts) < 1 || !str_eq(format_int(nat(ts)), ts) || (str_len(v) > 0 && !vec_ok(v) && !str_eq(v,encode_note(decode_note(v))))
    return false
  end
  if unsafe_value(decode_note(content)) || unsafe_value(ns) || unsafe_value(typ) || unsafe_value(id) || str_len(content) > 8192 || (str_len(content) > 0 && !str_eq(content,encode_note(decode_note(content))))
    return false
  end
  if str_eq(kind, "forget") || str_eq(kind, "restore")
    return str_len(content) == 0 && str_len(v) == 0
  end
  return (str_eq(kind, "save") || str_eq(kind, "update-summary")) && str_len(content) > 0
end

fn genesis() -> Str effect[Pure]
  return sha("augmem-v2")
end

# Keep line scans inline. In seq 7581 a Bytes argument copies the whole buffer.
# Rebuild all persisted columns from source, then verify every link and subtree.
fn replay(body: Str) -> Str effect[Pure]
  let b = utf8_bytes(body)
  let mut pos = 0
  let mut n = 0
  let mut ts = 0
  let mut tip = genesis()
  let mut stack = ""
  let mut base = 0
  let mut chunk = ""
  while pos < len(b)
    let mut e = pos
    while e < len(b) && b[e] != 10
      e = e + 1
    end
    if e == len(b) || e - pos < 66 || e - pos > 16384
      return ""
    end
    if e > base + str_len(chunk)
      base = pos
      chunk = str_slice(body, base, base + 65536)
    end
    let row = str_slice(chunk, pos - base + 65, e - base)
    let mut i = 0
    let mut pipes = 0
    while i < str_len(row) && pipes < 8
      if str_byte(row, i) == 124
        pipes = pipes + 1
      end
      i = i + 1
    end
    if pipes != 8 || !valid_row(row) || !str_eq(indexed(str_slice(row, 0, i - 1)), row)
      return ""
    end
    let stamp = nat(field(row, 4))
    if stamp < ts
      return ""
    end
    ts = stamp
    tip = digest(tip, n + 1, row)
    if !bytes_slice_eq(b, pos, cat(tip, "|"), false)
      return ""
    end
    stack = push_leaf(stack, n, tip)
    n = n + 1
    pos = e + 1
  end
  return pair(format_int(n), pair(tip, pair(stack, format_int(ts))))
end

fn header(n: Int, tip: Str, stack: Str, body: Str) -> Str effect[Pure]
  let h = pair("v2", pair(format_int(n), pair(tip, merkle(stack))))
  return pair(h, sha(pair(h, sha(body))))
end

fn marked(s: Str, id: Str) -> Bool effect[Pure]
  return str_contains(s, cat("|", cat(id, "|")))
end

fn mark(s: Str, id: Str) -> Str effect[Pure]
  return cat(s, cat(id, "|"))
end

fn match_value(filter: Str, value: Str) -> Bool effect[Pure]
  return str_len(filter) == 0 || str_eq(filter, value)
end

# Fold newest-first. Explicit ID opens retain superseded (but never hidden) history.
fn view(body: Str, cutoff: Int, ns: Str, typ: Str, tier: Str, id: Str, history: Str) -> Str effect[Pure]
  let b = utf8_bytes(body)
  let mut p = len(b)
  let mut toggled = "|"
  let mut hidden = "|"
  let mut seen = "|"
  let mut out = ""
  let mut block = ""
  let mut base = p
  let mut chunk = ""
  while p > 0
    let mut start = p - 1
    while start > 0 && b[start - 1] != 10
      start = start - 1
    end
    if start < base
      base = start - 65536
      if base < 0
        base = 0
      end
      chunk = str_slice(body, base, p)
    end
    let r = str_slice(chunk, start - base + 65, p - base - 1)
    let rid = field(r, 1)
    if (cutoff == 0 || nat(field(r, 4)) <= cutoff) && match_value(id, rid)
      let kind = field(r, 0)
      if str_eq(kind, "forget") || str_eq(kind, "restore")
        if !marked(toggled, rid)
          toggled = mark(toggled, rid)
          if str_eq(kind, "forget")
            hidden = mark(hidden, rid)
          end
        end
      else
        let space = field(r, 2)
        let key = field(r, 5)
        let group = cat(space, cat(":", key))
        let latest = str_len(history) > 0 || str_len(id) > 0 || str_len(key) == 0 || !marked(seen, group)
        if latest && str_len(key) > 0 && str_len(history) == 0
          seen = mark(seen, group)
        end
        if latest && match_value(history, key) && !marked(hidden, rid) && match_value(ns, space) && match_value(typ, field(r, 3)) && match_value(tier, field(r, 8))
          block = cat(block, cat(r, "\n"))
          if str_len(block) >= 8192
            out = cat(out, block)
            block = ""
          end
        end
      end
    end
    p = start
  end
  return cat(out, block)
end

fn matches(s: Str, term: Str) -> Int effect[Pure]
  let b = utf8_bytes(s)
  let mut n = 0
  let mut i = 0
  while i + str_len(term) <= len(b)
    if bytes_slice_eq(b, i, term, false)
      n = n + 1
    end
    i = i + 1
  end
  return n
end

fn word_count(s: Str) -> Int effect[Pure]
  return matches(s, " ") - 1
end

# Natural log for x >= 1, via range reduction and the atanh series.
fn log_pos(x: Float) -> Float effect[Pure]
  let mut t = x
  let mut acc = 0.0
  while t >= 2.0
    acc = acc + 0.6931471805599453
    t = t / 2.0
  end
  let z = (t - 1.0) / (t + 1.0)
  let mut u = z
  let mut i = 1
  while i < 21
    acc = acc + 2.0 * u / int_to_float(i)
    u = u * z * z
    i = i + 2
  end
  return acc
end

fn term_end(q: Str, start: Int) -> Int effect[Pure]
  let mut endpos = start + 1
  while endpos < str_len(q) && str_byte(q, endpos) != 32
    endpos = endpos + 1
  end
  return endpos
end

# [document count, total length, document frequency for each query word...]
fn stats(rows: Str, query: Str) -> List[Int] effect[Pure]
  let mut counts: List[Int] = [0, 0]
  let mut j = 0
  while j < word_count(query)
    counts = list_push(counts, 0)
    j = j + 1
  end
  let b = utf8_bytes(rows)
  let mut pos = 0
  let mut base = 0
  let mut chunk = ""
  while pos < len(b)
    let mut e = pos
    while e < len(b) && b[e] != 10
      e = e + 1
    end
    if e > base + str_len(chunk)
      base = pos
      chunk = str_slice(rows, base, base + 65536)
    end
    let w = field(str_slice(chunk, pos - base, e - base), 9)
    let mut c: List[Int] = [counts[0] + 1, counts[1] + word_count(w)]
    let mut i = 0
    while i + 1 < str_len(query)
      let stop = term_end(query, i)
      let mut v = counts[len(c)]
      if str_contains(w, str_slice(query, i, stop + 1))
        v = v + 1
      end
      c = list_push(c, v)
      i = stop
    end
    counts = c
    pos = e + 1
  end
  return counts
end

fn bm25(w: Str, q: Str, df: List[Int]) -> Int effect[Pure]
  if df[1] == 0
    return 0
  end
  let ratio = int_to_float(word_count(w) * df[0]) / int_to_float(df[1])
  let norm = 1.2 * (0.25 + 0.75 * ratio)
  let mut sum = 0.0
  let mut i = 0
  let mut j = 2
  while i + 1 < str_len(q)
    let stop = term_end(q, i)
    let tf = int_to_float(matches(w, str_slice(q, i, stop + 1)))
    let idf = log_pos((int_to_float(df[0]) + 1.0) / (int_to_float(df[j]) + 0.5))
    sum = sum + idf * tf * 2.2 / (tf + norm)
    i = stop
    j = j + 1
  end
  return float_to_int(sum * 10000.0)
end

fn score(r: Str, raw: Str, q: Str, v: Str, df: List[Int]) -> List[Int] effect[Pure]
  let w = field(r, 9)
  let mask = nat(field(r, 10))
  let bm = bm25(w, q, df)
  let mut tri = 0
  let b = utf8_bytes(q)
  let mut i = 1
  while i + 3 < len(b)
    if (mask & bit_for(b, i)) != 0 && str_contains(w, str_slice(q, i, i + 3))
      tri = tri + 1
    end
    i = i + 1
  end
  let d = dot(v, field(r, 11))
  let mut exact = 0
  if str_len(raw) > 0 && str_contains(decode_note(field(r,6)),raw)
    exact = 50000
  end
  if str_eq(raw, field(r, 2))
    exact = 100000000
  end
  if str_eq(raw, field(r, 1))
    exact = 200000000
  end
  let total = exact + bm + tri * 500 + d / 16
  return [total, bm, tri, d, exact]
end

# Each packed hit holds score and offset. Strict comparison preserves newest ties.
fn insert_hit(best: List[Int], hit: Int, k: Int) -> List[Int] effect[Pure]
  let mut out: List[Int] = []
  let mut added = false
  let mut i = 0
  while i < len(best) && len(out) < k
    if !added && hit / 100000000 > best[i] / 100000000
      out = list_push(out, hit)
      added = true
    end
    if len(out) < k
      out = list_push(out, best[i])
    end
    i = i + 1
  end
  if !added && len(out) < k
    out = list_push(out, hit)
  end
  return out
end

fn preview(s: Str) -> Str effect[Pure]
  return str_slice(s,0,edge(s,192))
end
fn record(r: Str) -> Str effect[Pure]
  let mut o = cat("{\"id\":", json_quote(field(r, 1)))
  o = cat(o, cat(",\"namespace\":", json_quote(field(r, 2))))
  o = cat(o, cat(",\"type\":", json_quote(field(r, 3))))
  o = cat(o, cat(",\"ts\":", field(r, 4)))
  o = cat(o, cat(",\"key\":", json_quote(field(r, 5))))
  o = cat(o, cat(",\"tier\":", json_quote(field(r, 8))))
  o = cat(o, cat(",\"content\":", json_quote(preview(decode_note(field(r, 6))))))
  return o
end

fn recall(rows: Str, p: Str, k: Int, corpus: List[Int]) -> Str effect[Pure]
  let careful = json_get_bool(p,"careful",false)
  let raw = text(p,"query")
  let q = words(raw)
  let v = vector(q, json_get_str(p, "vector"))
  let mut df = corpus
  if len(df) == 0
    df = stats(rows, q)
  end
  let b = utf8_bytes(rows)
  let mut best: List[Int] = []
  let mut pos = 0
  let mut base = 0
  let mut chunk = ""
  while pos < len(b)
    let mut e = pos
    while e < len(b) && b[e] != 10
      e = e + 1
    end
    if e > base + str_len(chunk)
      base = pos
      chunk = str_slice(rows, base, base + 65536)
    end
    let r = str_slice(chunk, pos - base, e - base)
    let s = score(r, raw, q, v, df)
    let mut rank = s[0] + 100000
    if careful && str_contains_ci(decode_note(field(r,6)),raw)
      rank = rank + 300000000
    end
    if len(best) < k || rank > best[k - 1] / 100000000
      best = insert_hit(best, rank * 100000000 + pos, k)
    end
    pos = e + 1
  end
  let mut text = ""
  let mut verdict = "ABSTAIN"
  let mut o = cat("{\"ok\":true,\"recall_k\":", cat(format_int(k), ",\"results\":["))
  let mut i = 0
  while i < len(best)
    if i > 0
      o = cat(o, ",")
    end
    let off = best[i] % 100000000
    let mut endpos = off
    while endpos < len(b) && b[endpos] != 10
      endpos = endpos + 1
    end
    let r = str_slice(rows, off, endpos)
    let s = score(r, raw, q, v, df)
    if s[1] > 0 || s[4] > 0 || (str_len(json_get_str(p, "vector")) > 0 && s[3] > 10000)
      verdict = "CLOSE_MATCH"
    end
    text = cat(text, cat("HIT rank=", cat(format_int(i + 1), cat(" id=", field(r, 1)))))
    text = cat(text,"\n")
    o = cat(o, cat(record(r), cat(",\"score\":", format_int(s[0]))))
    if json_get_bool(p, "explain", false)
      o = cat(o, cat(",\"bm25\":", format_int(s[1])))
      o = cat(o, cat(",\"trigrams\":", format_int(s[2])))
      o = cat(o, cat(",\"dot\":", format_int(s[3])))
      o = cat(o, cat(",\"exact\":", format_int(s[4])))
    end
    o = cat(o, "}")
    i = i + 1
  end
  if str_eq(verdict,"ABSTAIN")
    return cat("{\"ok\":true,\"recall_k\":",cat(format_int(k),",\"results\":[],\"output\":\"VERDICT=ABSTAIN\"}"))
  end
  text = cat(text, cat("VERDICT=", cat(verdict, "\n")))
  return cat(o, cat("],\"output\":", cat(json_quote(text), "}")))
end

fn id_of(p: Str) -> Str effect[Pure]
  let token = raw(p,"id")
  if nat(token) > 0
    return token
  end
  return text(p,"id")
end

fn source_row(kind: Str, id: Str, ns: Str, typ: Str, ts: Int, key: Str, content: Str, vec: Str) -> Str effect[Pure]
  return pair(pair(pair(kind, id), pair(ns, typ)), pair(pair(format_int(ts), key), pair(content, vec)))
end

fn first(s: Str) -> Str effect[Pure]
  let prefix = str_slice(s, 0, 32768)
  let b = utf8_bytes(prefix)
  let mut i = 0
  while i < len(b) && b[i] != 10
    i = i + 1
  end
  return str_slice(prefix, 0, i)
end

fn rest(s: Str) -> Str effect[Pure]
  return str_slice(s, str_len(first(s)) + 1, str_len(s))
end

# Receipt metadata is kept outside the hash input. Rebuild the previous state
# of this ID and the latest decision for this namespace/key under the same lock.
fn plan_event(body: Str, state: Str, method: Str, p: Str) -> Str effect[Io]
  let n = nat(field(state, 0))
  let mut prev = field(state, 1)
  let mut frontier = field(state, 2)
  let last_ts = nat(field(state, 3))
  let mut id = either(id_of(p),format_int(n+1))
  if str_len(id_of(p)) == 0
    let mut counter = 0
    while str_contains(body,cat("|save|",cat(id,"|")))
      counter = counter+1
      id = cat("s",cat(num(n+1),cat("-",num(counter))))
    end
  end
  let mut ns = either(text(p,"namespace"),"notes")
  let mut typ = either(text(p,"type"),"fact")
  let mut key = ""
  let mut content = text(p,"content")
  if str_eq(method,"save")
    key = either(key,revision_key(content))
    content = encode_note(content)
  end
  let mut vec = ""
  let ts = unix_seconds()
  if ts < last_ts || !ident(id) || !clean(ns) || !clean(key) || !clean(typ) || !clean(vec)
    return "65"
  end
  if str_eq(method, "update-summary")
    typ = "summary"
    key = "summary"
    ns = "_summary"
    content = encode_note(text(p,"summary"))
  end
  let toggle = str_eq(method, "forget") || str_eq(method, "restore")
  let b = utf8_bytes(body)
  let mut pos = len(b)
  let mut exists = false
  let mut hidden = false
  let mut checked = false
  let mut conflict = false
  let mut prior = ""
  let mut base = pos
  let mut chunk = ""
  while pos > 0
    let mut start = pos - 1
    while start > 0 && b[start - 1] != 10
      start = start - 1
    end
    if start < base
      base = start - 65536
      if base < 0
        base = 0
      end
      chunk = str_slice(body, base, pos)
    end
    let r = str_slice(chunk, start - base + 65, pos - base - 1)
    let kind = field(r, 0)
    let rid = field(r, 1)
    if str_eq(rid, id)
      if !checked
        hidden = str_eq(kind, "forget")
        checked = true
      end
      if str_eq(kind, "save") || str_eq(kind, "update-summary")
        exists = true
        if toggle
          ns = field(r, 2)
          typ = field(r, 3)
          key = field(r, 5)
          content = ""
          vec = ""
        end
      end
    end
    if !toggle && str_len(key) > 0 && str_len(prior) == 0 && str_eq(field(r, 2), ns) && str_eq(field(r, 5), key) && (str_eq(kind, "save") || str_eq(kind, "update-summary"))
      prior = rid
      conflict = str_eq(typ, "decision") && str_eq(field(r, 3), "decision") && !str_eq(field(r, 6), content)
    end
    pos = start
  end
  if toggle
    if !exists || str_eq(ns,"_upkeep") || hidden == str_eq(method, "forget")
      return "66"
    end
  else
    if exists
      return "65"
    end
  end
  let src = source_row(method,id,ns,typ,ts,key,content,vec)
  if !valid_row(src)
    return "65"
  end
  let row = indexed(src)
  prev = digest(prev,n+1,row)
  frontier = push_leaf(frontier,n,prev)
  let tail = cat(pair(prev,row),"\n")
  let updated = pair(format_int(n+1),pair(prev,pair(frontier,format_int(ts))))
  let mut o = cat("{\"ok\":true,\"id\":", json_quote(id))
  let receipt = cat("SAVED id=", cat(id, cat(" seq=", cat(format_int(n + 1), cat(" sha256=", prev)))))
  o = cat(o, cat(",\"receipt\":", json_quote(receipt)))
  o = cat(o, cat(",\"events\":", format_int(n + 1)))
  o = cat(o, cat(",\"decision_conflict\":", format_bool(conflict)))
  o = cat(o, cat(",\"supersedes\":", json_quote(prior)))
  let reply = cat(o, cat(",\"merkle_root\":", cat(json_quote(merkle(frontier)), "}")))
  return cat(reply, cat("\n", cat(updated, cat("\n", tail))))

end

fn writing(m: Str) -> Bool effect[Pure]
  return str_eq(m, "save") || str_eq(m, "restore") || str_eq(m, "forget") || str_eq(m, "update-summary")
end
fn recall_limit(p: Str) -> Int effect[Pure]
  return json_get_int(p, "k", 50)
end

# UTC civil dates, inclusive through the last second of "until".
fn day_start(s: Str) -> Int effect[Pure]
  if str_len(s) != 10 || str_byte(s,4) != 45 || str_byte(s,7) != 45
    return -1
  end
  let year = nat(str_slice(s,0,4))
  let month = nat(str_slice(s,5,7))
  let day = nat(str_slice(s,8,10))
  if year < 1970 || month < 1 || month > 12 || day < 1
    return -1
  end
  let y = year-1
  let mut days = (year-1970)*365 + y/4 - y/100 + y/400 - 477
  let mut feb = 28
  if year%4 == 0 && (year%100 != 0 || year%400 == 0)
    feb = 29
  end
  let months: List[Int] = [31,feb,31,30,31,30,31,31,30,31,30,31]
  if day > months[month-1]
    return -1
  end
  let mut i = 1
  while i < month
    days = days + months[i-1]
    i = i+1
  end
  return (days+day-1)*86400
end
fn edge(s: Str,limit: Int) -> Int effect[Pure]
  let mut endpos = limit
  if endpos >= str_len(s)
    return str_len(s)
  end
  while endpos > 0 && (str_byte(s,endpos) & 192) == 128
    endpos = endpos-1
  end
  return endpos
end
fn cursor_for(sc: Str,r: Str,pos: Int) -> Str effect[Pure]
  return cat(num(pos),cat(".",sha(pair(sc,pair(r,num(pos))))))
end
fn page(sc: Str,r: Str,cursor: Str) -> Str effect[Pure]
  let s = decode_note(field(r,6))
  let mut pos = 0
  if str_len(cursor) > 0
    let sep = h_find(cursor,0,46)
    if sep < 1
      return "66"
    end
    pos = nat(str_slice(cursor,0,sep))
    if pos < 1 || pos >= str_len(s) || edge(s,pos) != pos || !str_eq(cursor,cursor_for(sc,r,pos))
      return "66"
    end
  end
  let stop = edge(s,pos+512)
  let mut next = "null"
  if stop < str_len(s)
    next = json_quote(cursor_for(sc,r,stop))
  end
  let data = cat("{\"ok\":true,\"id\":",cat(json_quote(field(r,1)),",\"content\":"))
  let chunk = json_quote(str_slice(s,pos,stop))
  let meta = cat(",\"namespace\":",cat(json_quote(field(r,2)),cat(",\"type\":",json_quote(field(r,3)))))
  let tail = cat(meta,cat(",\"ts\":",cat(field(r,4),cat(",\"cursor\":",cat(next,"}")))))
  return cat(data,cat(chunk,tail))
end
fn within(rows: Str,since: Int,prefix: Str) -> Str effect[Pure]
  let b = utf8_bytes(rows)
  let mut pos = 0
  let mut out = ""
  while pos < len(b)
    let stop = next_line(b,pos)
    let r = str_slice(rows,pos,stop)
    if nat(field(r,4)) >= since && str_starts_with(field(r,2),prefix) && !str_eq(field(r,2),"_upkeep")
      out = cat(out,cat(r,"\n"))
    end
    pos = stop+1
  end
  return out
end
fn query_rows(body: Str,sc: Str,m: Str,p: Str) -> Str effect[Pure]
  let mut cutoff = nat(raw(p,"as_of"))
  if cutoff < 0
    cutoff = 0
  end
  let until = day_start(text(p,"until"))
  if until >= 0 && (cutoff == 0 || cutoff > until+86399)
    cutoff = until+86399
  end
  let rows = view(body,cutoff,"","","",id_of(p),"")
  if str_eq(m,"open")
    if str_len(rows) == 0 || str_eq(field(rows,2),"_upkeep")
      return "66"
    end
    return page(sc,first(rows),text(p,"cursor"))
  end
  let df: List[Int] = []
  return recall(within(rows,day_start(text(p,"since")),text(p,"namespace")),p,recall_limit(p),df)
end
# Constant-time string comparison (zero early exit on mismatch).
fn bearer_ct_eq(a: Str, b: Str) -> Bool effect[Pure]
  let ab = utf8_bytes(a)
  let bb = utf8_bytes(b)
  let an = len(ab)
  let bn = len(bb)
  let mut diff = an ^ bn
  let mut lim = an
  if bn > lim
    lim = bn
  end
  let mut i = 0
  while i < lim
    let mut ca = 0
    let mut cb = 0
    if i < an
      ca = ab[i]
    end
    if i < bn
      cb = bb[i]
    end
    diff = diff | (ca ^ cb)
    i = i + 1
  end
  return diff == 0
end
# SPDX-License-Identifier: Apache-2.0
# JSON cursor adapted from the clean-room bundle_guard_pure example.
fn is_hex_any(x: Int) -> Bool effect[Pure]
  return (x >= 48 && x <= 57) || (h_fold(x) >= 97 && h_fold(x) <= 102)
end
fn j_is_ws(b: Int) -> Bool effect[Pure]
  return b == 32 || b == 9 || b == 10 || b == 13
end

fn j_is_delim(b: Int) -> Bool effect[Pure]
  return j_is_ws(b) || b == 44 || b == 125 || b == 93
end

fn j_skip_ws(d: Bytes, pos: Int, n: Int) -> Int effect[Pure]
  let mut p = pos
  while p < n && j_is_ws(d[p])
    p = p + 1
  end
  return p
end

fn j_skip_str(d: Bytes, pos: Int, n: Int) -> Int effect[Pure]
  if pos >= n || d[pos] != 34
    return -1
  end
  let mut p = pos + 1
  while p < n
    let b = d[p]
    if b < 32
      return -1
    else if b == 92
      if p + 1 >= n
        return -1
      end
      let e = d[p + 1]
      if e == 34 || e == 92 || e == 47 || e == 98 || e == 102 || e == 110 || e == 114 || e == 116
        p = p + 2
      else if e == 117 && p + 6 <= n && is_hex_any(d[p + 2]) && is_hex_any(d[p + 3]) && is_hex_any(d[p + 4]) && is_hex_any(d[p + 5])
        p = p + 6
      else
        return -1
      end
    else if b == 34
      return p + 1
    else
      p = p + 1
    end
  end
  return -1
end

fn j_has_bs(d: Bytes, a: Int, b: Int) -> Bool effect[Pure]
  let mut i = a
  while i < b
    if d[i] == 92
      return true
    end
    i = i + 1
  end
  return false
end

fn j_is_lit(d: Bytes, pos: Int, n: Int, lit: Str) -> Bool effect[Pure]
  let p = j_skip_ws(d, pos, n)
  let l = str_len(lit)
  if p + l > n || !bytes_slice_eq(d, p, lit, false)
    return false
  end
  return p + l == n || j_is_delim(d[p + l])
end

fn j_digits(d: Bytes, pos: Int, n: Int) -> Int effect[Pure]
  let mut p = pos
  while p < n && d[p] >= 48 && d[p] <= 57
    p = p + 1
  end
  return p
end

fn j_skip_num(d: Bytes, pos: Int, n: Int) -> Int effect[Pure]
  let mut p = pos
  if p < n && d[p] == 45
    p = p + 1
  end
  if p >= n
    return -1
  end
  if d[p] == 48
    p = p + 1
  else if d[p] >= 49 && d[p] <= 57
    p = j_digits(d, p + 1, n)
  else
    return -1
  end
  if p < n && d[p] == 46
    let q = j_digits(d, p + 1, n)
    if q == p + 1
      return -1
    end
    p = q
  end
  if p < n && (d[p] == 101 || d[p] == 69)
    p = p + 1
    if p < n && (d[p] == 43 || d[p] == 45)
      p = p + 1
    end
    let q = j_digits(d, p, n)
    if q == p
      return -1
    end
    p = q
  end
  if p < n && !j_is_delim(d[p])
    return -1
  end
  return p
end

fn j_pair_val(d: Bytes, p: Int, stop: Int) -> Int effect[Pure]
  let vp = j_skip_ws(d, p, stop)
  if vp >= stop || d[vp] != 58
    return -1
  end
  return j_skip_ws(d, vp + 1, stop)
end

fn j_step_sep(d: Bytes, ve: Int, stop: Int) -> Int effect[Pure]
  let p = j_skip_ws(d, ve, stop)
  if p < stop && d[p] == 44
    let nxt = j_skip_ws(d, p + 1, stop)
    if nxt >= stop || d[nxt] == 125
      return -1
    end
    return nxt
  end
  if p < stop && d[p] != 125
    return -1
  end
  return p
end

fn j_skip_obj(d: Bytes, s: Str, pos: Int, n: Int, depth: Int) -> Int effect[Pure]
  if depth > 32 || pos >= n || d[pos] != 123
    return -1
  end
  let mut p = j_skip_ws(d, pos + 1, n)
  let mut seen = "\n"
  while p < n && d[p] != 125
    let ke = j_skip_str(d, p, n)
    if ke < 0 || j_has_bs(d, p + 1, ke - 1)
      return -1
    end
    let mk = str_concat("\n", str_concat(str_slice(s, p + 1, ke - 1), "\n"))
    if str_contains(seen, mk)
      return -1
    end
    seen = str_concat(seen, mk)
    let vp = j_pair_val(d, ke, n)
    if vp < 0
      return -1
    end
    let ve = j_skip_val(d, s, vp, n, depth + 1)
    if ve < 0
      return -1
    end
    p = j_step_sep(d, ve, n)
    if p < 0
      return -1
    end
  end
  if p >= n || d[p] != 125
    return -1
  end
  return p + 1
end

fn j_skip_arr(d: Bytes, s: Str, pos: Int, n: Int, depth: Int) -> Int effect[Pure]
  if depth > 32 || pos >= n || d[pos] != 91
    return -1
  end
  let mut p = j_skip_ws(d, pos + 1, n)
  while p < n && d[p] != 93
    let ve = j_skip_val(d, s, p, n, depth + 1)
    if ve < 0
      return -1
    end
    p = j_skip_ws(d, ve, n)
    if p < n && d[p] == 44
      p = j_skip_ws(d, p + 1, n)
      if p >= n || d[p] == 93
        return -1
      end
    else if p < n && d[p] != 93
      return -1
    end
  end
  if p >= n || d[p] != 93
    return -1
  end
  return p + 1
end

fn j_skip_val(d: Bytes, s: Str, pos: Int, n: Int, depth: Int) -> Int effect[Pure]
  if depth > 32
    return -1
  end
  let p = j_skip_ws(d, pos, n)
  if p >= n
    return -1
  end
  let b = d[p]
  if b == 34
    return j_skip_str(d, p, n)
  else if b == 123
    return j_skip_obj(d, s, p, n, depth)
  else if b == 91
    return j_skip_arr(d, s, p, n, depth)
  else if b == 116 && j_is_lit(d, p, n, "true")
    return p + 4
  else if b == 102 && j_is_lit(d, p, n, "false")
    return p + 5
  else if b == 110 && j_is_lit(d, p, n, "null")
    return p + 4
  else if b == 45 || (b >= 48 && b <= 57)
    return j_skip_num(d, p, n)
  end
  return -1
end

fn num(n: Int) -> Str effect[Pure]
  return format_int(n)
end
# A quoted JSON string is one WAL field. Escape vertical bars before indexing.
fn encode_note(content: Str) -> Str effect[Pure]
  let s = json_quote(content)
  let mut start = 0
  let mut out = ""
  let mut i = h_find(s,0,124)
  while i >= 0
    out = cat(out,cat(str_slice(s,start,i),"\\u007c"))
    start = i+1
    i = h_find(s,start,124)
  end
  return cat(out,str_slice(s,start,str_len(s)))
end
fn decode_note(token: Str) -> Str effect[Pure]
  if str_len(token) == 0
    return ""
  end
  return json_get_str(cat("{\"v\":",cat(token,"}")),"v")
end
fn revision_key(s: Str) -> Str effect[Pure]
  let sep = h_find(s,0,58)
  let eq = h_find(s,0,61)
  if sep < 1 || eq <= sep+1
    return ""
  end
  let kind = str_slice(s,0,sep)
  let key = h_trim(str_slice(s,sep+1,eq))
  if (h_equal(kind,"Live now") || h_equal(kind,"Correction") || h_equal(kind,"Live-now")) && ident(key)
    return key
  end
  return ""
end
# The only writable namespace is a provisioned, private fixture below cwd.
fn valid_obj(s: Str) -> Bool effect[Pure]
  let d = utf8_bytes(s)
  let n = len(d)
  if n < 2 || n > 16384 || str_contains(s,"\\u0000")
    return false
  end
  let e = j_skip_obj(d,s,j_skip_ws(d,0,n),n,0)
  return e > 0 && j_skip_ws(d,e,n) == n
end
# Called only on validated objects. Keep the original JSON type of the id.
fn raw(s: Str,key: Str) -> Str effect[Pure]
  let d = utf8_bytes(s)
  let n = len(d)
  let start = j_skip_ws(d,0,n)
  if start >= n || d[start] != 123
    return ""
  end
  let mut i = j_skip_ws(d,start+1,n)
  while i < n && d[i] == 34
    let ke = j_skip_str(d,i,n)
    let v = j_pair_val(d,ke,n)
    let e = j_skip_val(d,s,v,n,1)
    if str_eq(str_slice(s,i+1,ke-1),key)
      return str_slice(s,v,e)
    end
    i = j_step_sep(d,e,n)
    if i < 0
      return ""
    end
  end
  return ""
end
fn text(s: Str,key: Str) -> Str effect[Pure]
  let token = raw(s,key)
  if !str_starts_with(token,"\"")
    return ""
  end
  return json_get_str(cat("{\"v\":",cat(token,"}")),"v")
end
fn key_prefix(s: Str,pattern: Str) -> Bool effect[Pure]
  let mut i = 0
  while i+str_len(pattern) <= str_len(s)
    if (i == 0 || !is_alnum_ascii(str_byte(s,i-1))) && h_equal(str_slice(s,i,i+str_len(pattern)),pattern)
      return true
    end
    i = i+1
  end
  return false
end
fn unsafe_value(s: Str) -> Bool effect[Pure]
  return str_contains_ci(s,"github_pat_") || str_contains_ci(s,"private key") || str_contains_ci(s,"ghp_") || str_contains_ci(s,"bearer ") || str_contains_ci(s,"password=") || str_contains_ci(s,"password:") || str_contains_ci(s,"api_key") || str_contains_ci(s,"api-key") || key_prefix(s,"sk-") || str_contains_ci(s,"xoxb-") || key_prefix(s,"AKIA") || str_contains_ci(s,"api key:") || str_contains_ci(s,"api key=") || str_contains_ci(s,"password =") || str_contains_ci(s,"token:") || str_contains_ci(s,"secret=") || str_contains_ci(s,"xoxp-") || str_contains_ci(s,"glpat-") || str_contains_ci(s,"token=")
end
fn scope(row: Str) -> Str effect[Pure]
  return sha(pair(field(row,1),field(row,2)))
end
fn registry_ok(rows: Str) -> Bool effect[Pure]
  let mut r = rows
  let mut seen = "|"
  if str_len(rows) < 70 || str_len(rows) > 8192 || !str_ends_with_ci(rows,"\n")
    return false
  end
  while str_len(r) > 0
    let row = first(r)
    let h = field(row,0)
    let url = field(row,3)
    if matches(row,"|") != 3 || str_len(h) != 64 || marked(seen,h) || !ident(field(row,1)) || !ident(field(row,2)) || marked(seen,scope(row))
      return false
    end
    let mut i = 0
    while i < 64
      if !is_hex_any(str_byte(h,i)) || lower_byte(str_byte(h,i)) != str_byte(h,i)
        return false
      end
      i = i+1
    end
    if !str_eq(url,"local")
      return false
    end
    seen = mark(mark(seen,h),scope(row))
    r = rest(r)
  end
  return true
end
fn authenticate(rows: Str,head: Str) -> Str effect[Pure]
  let mut pos = h_end(head,0)+2
  let mut hits = 0
  while pos+2 < str_len(head)
    let stop = h_end(head,pos)
    if stop <= pos
      return ""
    end
    let sep = h_find(head,pos,58)
    if h_equal(str_slice(head,pos,sep),"authorization")
      hits = hits+1
    end
    pos = stop+2
  end
  let a = http_header(head,"authorization")
  if hits != 1 || !str_starts_with(a,"Bearer ") || str_len(a) < 39 || str_len(a) > 263
    return ""
  end
  let hash = sha(str_slice(a,7,str_len(a)))
  let mut result = ""
  let mut r = rows
  while str_len(r) > 0
    let row = first(r)
    if bearer_ct_eq(hash,field(row,0))
      result = row
    end
    r = rest(r)
  end
  return result
end
fn image(sc: Str,body: Str,state: Str) -> Str effect[Pure]
  let h = header(nat(field(state,0)),field(state,1),field(state,2),body)
  return cat(sha(pair(sc,h)),cat("\n",body))
end
extern fn fork_proc() -> Int effect[Io] safety[Safe] c_symbol "fork"
extern fn wait_child(p: Int, st: Int, opt: Int) -> Int effect[Io] safety[Safe] c_symbol "waitpid"
fn bind_host(raw: Str) -> Str effect[Pure]
  if str_len(raw) == 0 || str_eq(raw, "localhost")
    return "localhost"
  end
  return ""
end
fn bind_host_allowed(raw: Str) -> Bool effect[Pure]
  return str_len(bind_host(raw)) > 0
end
fn scope_gen_offset(si: Int) -> Int effect[Pure]
  return 8 + si * 8
end
fn max_workers() -> Int effect[Pure]
  return 16
end
fn reap_children(active: Int) -> Int effect[Io]
  let mut cur = active
  let mut done = 0
  while cur > 0 && done == 0
    let p = wait_child(-1, 0, 1)
    if p > 0
      cur = cur - 1
    else
      done = 1
    end
  end
  return cur
end
fn is_readonly_op(m: Str) -> Bool effect[Pure]
  return str_eq(m, "recall") || str_eq(m, "open")
end
fn refine_shortlist_cap(k: Int) -> Int effect[Pure]
  let mut cap = k * 4
  if cap < 64
    cap = 64
  end
  if cap > 256
    cap = 256
  end
  return cap
end
fn local_call(ctx: Int,row: Str,m: Str,p: Str) -> Str effect[Io]
  let sc = scope(row)
  let mut uctx = ctx
  let sfp = fingerprint(sc)
  let mut si = 0
  let mut sidx = 0
  while si < 8
    if rd(ctx+440+si*8) == sfp && rd(ctx+376+si*8) > 0
      uctx = rd(ctx+376+si*8)
      sidx = si
    end
    si = si + 1
  end
  let path = cat("mcp-fixture/",sc)
  let lock = cat(path,".lock")
  if !private_dir(fs_realpath(".")) || !str_eq(fs_realpath("mcp-fixture"),cat(fs_realpath("."),"/mcp-fixture")) || !private_dir(fs_realpath("mcp-fixture"))
    return "65"
  end
  if is_readonly_op(m)
    return transaction(uctx,cat(path,".wal"),sc,m,p)
  end
  if fs_lstat(lock)[0] != 0 && !regular(lock)
    return "65"
  end
  let fd = fs_flock_lock(lock)
  if fd < 1
    return "65"
  end
  let out = transaction(uctx,cat(path,".wal"),sc,m,p)
  if str_starts_with(out,"{") && !str_eq(out,"{}")
    let _ = fetch_add(rd(ctx+344)+scope_gen_offset(sidx), 1, 3)
  end
  let _ = fs_flock_unlock(fd)
  return out
end
fn allowed(m: Str) -> Bool effect[Pure]
  return ident(m) && marked("|save|open|forget|restore|recall|update_summary|upkeep_done|",m)
end
fn params_ok(row: Str,m: Str,p: Str) -> Bool effect[Pure]
  if !valid_obj(p) || !allowed(m)
    return false
  end
  let d = utf8_bytes(p)
  let n = len(d)
  let mut i = j_skip_ws(d,j_skip_ws(d,0,n)+1,n)
  while i < n && d[i] == 34
    let ke = j_skip_str(d,i,n)
    let key = str_slice(p,i+1,ke-1)
    let v = j_pair_val(d,ke,n)
    let e = j_skip_val(d,p,v,n,1)
    let val = str_slice(p,v,e)
    let word = text(p,key)
    if !ident(key) || unsafe_value(word)
      return false
    end
    if str_eq(key,"project_id") && (str_eq(m,"save") || str_eq(m,"update_summary"))
      if !str_eq(word,field(row,2))
        return false
      end
    else if str_eq(m,"recall") && (str_eq(key,"k") || str_eq(key,"as_of"))
      if nat(val) < 1 || (str_eq(key,"k") && nat(val) > 200)
        return false
      end
    else if str_eq(m,"recall") && str_eq(key,"careful")
      if !str_eq(val,"true") && !str_eq(val,"false")
        return false
      end
    else if str_eq(m,"recall") && (str_eq(key,"since") || str_eq(key,"until"))
      if day_start(word) < 0
        return false
      end
    else if str_eq(key,"id") && marked("|open|forget|restore|",m)
      if !ident(word) && nat(val) < 1
        return false
      end
    else if str_eq(m,"save") && str_eq(key,"type")
      if !ident(word) || !marked("|fact|decision|preference|task|discovery|handoff|test_result|",word)
        return false
      end
    else if str_eq(key,"namespace") && (str_eq(m,"save") || str_eq(m,"recall"))
      let prefix = str_eq(m,"recall") && str_ends_with_ci(word,"/") && path_ok(cat(word,"x"))
      if (!prefix && !path_ok(word)) || str_starts_with(word,"/") || str_starts_with(word,"_") || str_len(word) > 128
        return false
      end
    else
      let save = str_eq(m,"save") && str_eq(key,"content")
      let find = str_eq(m,"recall") && str_eq(key,"query")
      let summary = str_eq(m,"update_summary") && str_eq(key,"summary")
      let optional = (str_eq(m,"forget") && str_eq(key,"reason")) || (str_eq(m,"open") && str_eq(key,"cursor"))
      if (!save && !find && !summary && !optional) || str_len(h_trim(word)) == 0 || str_len(word) > 4096
        return false
      end
    end
    i = j_step_sep(d,e,n)
  end
  if str_eq(m,"save")
    return str_len(text(p,"content")) > 0
  end
  if str_eq(m,"update_summary")
    return str_len(text(p,"summary")) > 0
  end
  if str_eq(m,"recall")
    let last = day_start(text(p,"until"))
    return str_len(text(p,"query")) > 0 && str_len(text(p,"query")) <= 256 && (last < 0 || last >= day_start(text(p,"since")))
  end
  return str_eq(m,"upkeep_done") || str_len(id_of(p)) > 0
end
fn tool(name: Str,fields: Str,required: Str,desc: Str) -> Str effect[Pure]
  let a = cat("{\"name\":\"memory_",cat(name,cat("\",\"description\":",json_quote(desc))))
  let b = cat(",\"inputSchema\":{\"type\":\"object\",\"properties\":{",fields)
  let mut req = ""
  if str_len(required) > 0
    req = json_quote(required)
  end
  return cat(a,cat(b,cat("},\"additionalProperties\":false,\"required\":[",cat(req,"]}}"))))
end
fn catalog() -> Str effect[Pure]
  let project = "\"project_id\":{\"type\":\"string\"},"
  let ns = "\"namespace\":{\"type\":\"string\"},"
  let typ = "\"type\":{\"type\":\"string\",\"enum\":[\"fact\",\"decision\",\"preference\",\"task\",\"discovery\",\"handoff\",\"test_result\"]},"
  let save = tool("save",cat(project,cat(ns,cat(typ,"\"content\":{\"type\":\"string\",\"maxLength\":4096}"))),"content","Save one record.")
  let dates = "\"since\":{\"type\":\"string\",\"format\":\"date\"},\"until\":{\"type\":\"string\",\"format\":\"date\"},"
  let options = "\"careful\":{\"type\":\"boolean\"},\"as_of\":{\"type\":\"integer\",\"minimum\":1},"
  let find = tool("recall",cat(ns,cat(dates,cat(options,"\"query\":{\"type\":\"string\",\"maxLength\":256},\"k\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":200,\"default\":50}"))),"query","Search records by query, namespace prefix and UTC dates.")
  let id = "\"id\":{\"type\":[\"integer\",\"string\"]}"
  let a = cat("{\"tools\":[",cat(save,cat(",",cat(find,","))))
  let open = tool("open",cat(id,",\"cursor\":{\"type\":\"string\"}"),"id","Read a page and continue with its cursor.")
  let forget = tool("forget",cat(id,",\"reason\":{\"type\":\"string\"}"),"id","Hide a record.")
  let b = cat(open,cat(",",cat(forget,cat(",",tool("restore",id,"id","Restore a hidden record.")))))
  let summary = tool("update_summary",cat(project,"\"summary\":{\"type\":\"string\",\"maxLength\":4096}"),"summary","Append a new project summary.")
  let done = tool("upkeep_done","","","Record completion of upkeep.")
  return cat(a,cat(b,cat(",",cat(summary,cat(",",cat(done,"]}"))))))
end
fn reply(id: Str,val: Str) -> Str effect[Pure]
  return cat("{\"jsonrpc\":\"2.0\",\"id\":",cat(id,cat(",",cat(val,"}"))))
end
fn success(id: Str,val: Str) -> Str effect[Pure]
  return reply(id,cat("\"result\":",val))
end
fn err(id: Str,c: Int,reason: Str) -> Str effect[Pure]
  return reply(id,cat("\"error\":{\"code\":",cat(num(c),cat(",\"message\":",cat(json_quote(reason),"}")))))
end
fn tool_result(id: Str,out: Str) -> Str effect[Pure]
  let failed = !str_starts_with(out,"{")
  let mut msg = out
  if failed
    msg = "Request refused or record unavailable"
  end
  let a = cat("{\"content\":[{\"type\":\"text\",\"text\":",cat(json_quote(msg),"}],\"isError\":"))
  return success(id,cat(a,cat(format_bool(failed),"}")))
end
fn dispatch(ctx: Int,row: Str,s: Str) -> Str effect[Io]
  if !valid_obj(s)
    let d = utf8_bytes(s)
    let e = j_skip_val(d,s,0,len(d),0)
    if e > 0 && j_skip_ws(d,e,len(d)) == len(d)
      return err("null",-32600,"Invalid request")
    end
    return err("null",-32700,"Parse error")
  end
  let id = raw(s,"id")
  let method = text(s,"method")
  if !str_eq(text(s,"jsonrpc"),"2.0") || str_len(method) == 0 || str_len(id) > 128 || str_starts_with(id,"[") || str_starts_with(id,"{") || str_eq(id,"true") || str_eq(id,"false")
    return err("null",-32600,"Invalid request")
  end
  if str_len(id) == 0
    return ""
  end
  let params = either(raw(s,"params"),"{}")
  if !valid_obj(params)
    return err(id,-32602,"Invalid params")
  end
  if str_eq(method,"initialize")
    let mut v = text(params,"protocolVersion")
    if !str_eq(v,"2025-03-26") && !str_eq(v,"2024-11-05")
      v = "2025-06-18"
    end
    return success(id,cat("{\"protocolVersion\":",cat(json_quote(v),",\"capabilities\":{\"tools\":{\"listChanged\":false}},\"serverInfo\":{\"name\":\"augctl-aug\",\"version\":\"0.6.0\"},\"instructions\":\"Scoped to the configured project.\"}")))
  end
  if str_eq(method,"ping")
    return success(id,"{}")
  end
  if str_eq(method,"tools/list")
    return success(id,catalog())
  end
  if !str_eq(method,"tools/call")
    return err(id,-32601,"Method not found")
  end
  let name = text(params,"name")
  let args = either(raw(params,"arguments"),"{}")
  if !str_starts_with(name,"memory_") || !valid_obj(args)
    return err(id,-32602,"Invalid params")
  end
  let m = str_slice(name,7,str_len(name))
  if !params_ok(row,m,args)
    return tool_result(id,"66")
  end
  let out = local_call(ctx,row,m,args)
  if str_eq(out,"65")
    return "65"
  end
  return tool_result(id,out)
end
fn send_json(fd: Int,status: Str,body: Str) -> Bool effect[Io]
  let a = cat("HTTP/1.1 ",cat(status,"\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: "))
  return http_send(fd,cat(a,cat(num(str_len(body)),cat("\r\n\r\n",body))))
end
fn serve_one(ctx: Int,fd: Int,rows: Str) -> Int effect[Io]
  let head = http_head(fd,true,3000)
  let size = http_frame(head,true)
  let path = http_target(head)
  let method = http_method(head)
  if size < 0 || size > 16384 || str_len(http_header(head,"origin")) > 0
    let _ = send_json(fd,"400 Bad Request","{}")
    return 0
  end
  if !str_eq(path,"/mcp") && !str_eq(path,"/healthz")
    let _ = send_json(fd,"404 Not Found","{}")
    return 0
  end
  let row = authenticate(rows,head)
  if str_len(row) == 0
    let _ = send_json(fd,"401 Unauthorized","{}")
    return 0
  end
  if str_eq(path,"/healthz") && str_eq(method,"GET")
    let _ = send_json(fd,"200 OK","{\"ok\":true}")
    return 0
  end
  if !str_eq(method,"POST") || !str_eq(path,"/mcp")
    let _ = send_json(fd,"405 Method Not Allowed","{}")
    return 0
  end
  let data = http_text(fd,size,3000,"")
  let mut out = dispatch(ctx,row,data)
  if str_len(out) > 65528
    out = err(raw(data,"id"),-32001,"Response too large, reduce k")
  end
  if str_eq(out,"65")
    let _ = send_json(fd,"500 Internal Server Error","{}")
    return 65
  end
  if str_len(out) == 0
    let _ = send_json(fd,"202 Accepted","")
  else
    let accept = http_header(head,"accept")
    if str_contains_ci(accept,"text/event-stream") && !str_contains_ci(accept,"application/json")
      let _ = sse_start(fd) && sse_event(fd,out) && sse_end(fd)
    else
      let _ = send_json(fd,"200 OK",out)
    end
  end
  return 0
end
fn seed_denied(op: Str, flag: Str) -> Bool effect[Pure]
  return str_eq(op,"seed") && !str_eq(flag,"1")
end
fn start() -> Int effect[Io]
  if !str_eq(env_get("AUG_READONLY_GATE"),"1") || cli_argc() < 2
    return 64
  end
  let ctx = context()
  let op = cli_arg(1)
  if seed_denied(op,env_get("TEST_SEED"))
    return 65
  end
  let cfg = "mcp-fixture/scopes"
  if !regular(cfg) || fs_lstat(cfg)[1] % 64 != 0 || !private_dir(fs_realpath(".")) || !private_dir(fs_realpath("mcp-fixture")) || !str_eq(fs_realpath("mcp-fixture"),cat(fs_realpath("."),"/mcp-fixture"))
    return 65
  end
  let rows = str_from_bytes(fs_read_bytes(cfg))
  if str_len(rows) != fs_lstat(cfg)[2] || !registry_ok(rows)
    return 65
  end
  let mut r = rows
  let mut job = "audit"
  if str_eq(op,"migrate") || str_eq(op,"jsonl") || str_eq(op,"seed") || str_eq(op,"compact") || (str_eq(op,"crash") && str_eq(env_get("TEST_TORN"),"1"))
    return offline(ctx,rows,op)
  end
  if str_eq(op,"init")
    job = "init"
  end
  let mut si = 0
  let cache_scopes = !str_eq(op,"init") && !str_eq(op,"audit")
  while str_len(r) > 0
    let row = first(r)
    let mut sctx = ctx
    if cache_scopes && si > 0 && si < 8
      sctx = context()
      let _ = wr(sctx+344, rd(ctx+344))
    end
    if cache_scopes && si < 8
      let _ = wr(ctx+376+si*8, sctx)
      let _ = wr(ctx+440+si*8, fingerprint(scope(row)))
      let _ = wr(sctx+504, 0)
    end
    if str_eq(field(row,3),"local") && !str_eq(local_call(sctx,row,job,"{}"),"{}")
      return 65
    end
    si = si + 1
    r = rest(r)
  end
  if str_eq(op,"init") || str_eq(op,"audit")
    return 0
  end
  let shadow = str_eq(op,"shadow") && cli_argc() == 2
  if !shadow && (!str_eq(op,"serve") || cli_argc() != 4)
    return 64
  end
  let mut port = 18461
  let mut count = 1
  if !shadow
    port = nat(cli_arg(2))
    count = nat(cli_arg(3))
  end
  if port < 0 || port > 65535 || count < 1 || count > 10000
    return 64
  end
  let bhost = bind_host(env_get("AUGMEM_BIND_HOST"))
  if str_len(bhost) == 0
    return 65
  end
  let listener = net_tcp_listen(bhost,port)
  if listener < 0
    return 69
  end
  print_line(num(net_tcp_local_port(listener)))
  let mut i = 0
  let mut rc = 0
  let mut active = 0
  while (shadow || i < count) && rc == 0
    active = reap_children(active)
    while active >= max_workers()
      let wp = wait_child(-1, 0, 0)
      if wp > 0
        active = active - 1
      else
        active = 0
      end
    end
    let fd = net_tcp_accept(listener,15000)
    if fd < 0
      if !shadow
        rc = 70
      end
    else
      # Refresh any scope whose shared write-generation bumped inside an exiting child
      # AFTER accept() and BEFORE fork() so the very first post-write reader inherits fresh state.
      let mut rr = rows
      let mut rsi = 0
      while str_len(rr) > 0 && rsi < 8
        let rrow = first(rr)
        let rsctx = rd(ctx+376+rsi*8)
        if rsctx > 0 && str_eq(field(rrow,3),"local")
          let rsh = rd(ctx+344)
          let rgen = c_atomic_load(rsh+scope_gen_offset(rsi), 2)
          if rgen != rd(rsctx+504)
            while active > 0
              let wp2 = wait_child(-1, 0, 0)
              if wp2 > 0
                active = active - 1
              else
                active = 0
              end
            end
            let rsc = scope(rrow)
            let rwal = cat("mcp-fixture/",cat(rsc,".wal"))
            let _ = verifyhead(rsctx,rwal,rsc,str_from_bytes(fs_read_bytes(rwal)))
            let _ = wr(rsctx+504, rgen)
          end
        end
        rsi = rsi + 1
        rr = rest(rr)
      end
      let cid = fork_proc()
      if cid == 0
        let _ = net_close(listener)
        let crc = serve_one(ctx,fd,rows)
        let _ = net_close(fd)
        return crc
      end
      if cid > 0
        let _ = net_close(fd)
        active = active + 1
      else
        rc = serve_one(ctx,fd,rows)
        let _ = net_close(fd)
      end
    end
    i = i+1
  end
  while active > 0
    let wp = wait_child(-1, 0, 0)
    if wp > 0
      active = active - 1
    else
      active = 0
    end
  end
  let _ = net_close(listener)
  print_line(cat("cache_hits=",num(rd(rd(ctx+344)))))
  return rc
end
fn main() -> Int effect[Io]
  return exit_code(start())
end

# augmem-import. Only accept explicitly attributed, schema-checked flat exports.
# Field 7 holds the original physical line as an escaped string, including EOL.
fn import_row(scrow: Str,s: Str) -> Str effect[Pure]
  if !valid_obj(s) || !str_eq(text(s,"tenant"),field(scrow,1)) || !str_eq(text(s,"project_id"),field(scrow,2))
    return ""
  end
  let d = utf8_bytes(s)
  let n = len(d)
  let mut i = j_skip_ws(d,j_skip_ws(d,0,n)+1,n)
  while i < n && d[i] == 34
    let ke = j_skip_str(d,i,n)
    let key = str_slice(s,i+1,ke-1)
    if !ident(key) || !marked("|id|tenant|project_id|namespace|type|ts|content|",key) || unsafe_value(text(s,key))
      return ""
    end
    let v = j_pair_val(d,ke,n)
    i = j_step_sep(d,j_skip_val(d,s,v,n,1),n)
  end
  let ns = text(s,"namespace")
  let typ = text(s,"type")
  let content = text(s,"content")
  if !ident(id_of(s)) || !path_ok(ns) || str_starts_with(ns,"_") || str_len(ns) > 128 || !ident(typ) || str_len(h_trim(content)) == 0 || str_len(content) > 4096
    return ""
  end
  let ts = nat(raw(s,"ts"))
  let src = source_row("save",id_of(s),ns,typ,ts,revision_key(content),encode_note(content),encode_note(s))
  if !valid_row(src)
    return ""
  end
  return indexed(src)
end
extern fn alloc(a: Int,n: Int,p: Int,f: Int,d: Int,o: Int) -> Int effect[Io] safety[Safe] c_symbol "mmap"
extern fn release(a: Int,n: Int) -> Int effect[Io] safety[Safe] c_symbol "munmap"
extern fn get(a: Int,o: Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_load_8"
extern fn put(a: Int,v: Int,o: Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_exchange_8"
extern fn pop(a: Int) -> Int effect[Io] safety[Safe] c_symbol "__builtin_popcountll"
extern fn open_read(s: Str,flags: Int) -> Int effect[Io] safety[Safe] c_symbol "__open_2"
extern fn byteget(a:Int,o:Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_load_1"
extern fn filesize(fd:Int,off:Int,whence:Int) -> Int effect[Io] safety[Safe] c_symbol "__lseek"
fn mem(n: Int) -> Int effect[Io]
  assert n > 0 && n <= 240000000
  let a = alloc(0,n,3,34,-1,0)
  assert a > 0 && a % 64 == 0
  return a
end
fn rd(a:Int) -> Int effect[Io]
  return get(a,0)
end
fn wr(a:Int,v:Int) -> Int effect[Io]
  return put(a,v,0)
end
fn fwht(x: List[Int]) -> List[Int] effect[Pure]
  let b1 = [x[0] + x[1], x[0] - x[1], x[2] + x[3], x[2] - x[3], x[4] + x[5], x[4] - x[5], x[6] + x[7], x[6] - x[7], x[8] + x[9], x[8] - x[9], x[10] + x[11], x[10] - x[11], x[12] + x[13], x[12] - x[13], x[14] + x[15], x[14] - x[15]]
  let b2 = [b1[0] + b1[2], b1[1] + b1[3], b1[0] - b1[2], b1[1] - b1[3], b1[4] + b1[6], b1[5] + b1[7], b1[4] - b1[6], b1[5] - b1[7], b1[8] + b1[10], b1[9] + b1[11], b1[8] - b1[10], b1[9] - b1[11], b1[12] + b1[14], b1[13] + b1[15], b1[12] - b1[14], b1[13] - b1[15]]
  let b4 = [b2[0] + b2[4], b2[1] + b2[5], b2[2] + b2[6], b2[3] + b2[7], b2[0] - b2[4], b2[1] - b2[5], b2[2] - b2[6], b2[3] - b2[7], b2[8] + b2[12], b2[9] + b2[13], b2[10] + b2[14], b2[11] + b2[15], b2[8] - b2[12], b2[9] - b2[13], b2[10] - b2[14], b2[11] - b2[15]]
  let b8 = [b4[0] + b4[8], b4[1] + b4[9], b4[2] + b4[10], b4[3] + b4[11], b4[4] + b4[12], b4[5] + b4[13], b4[6] + b4[14], b4[7] + b4[15], b4[0] - b4[8], b4[1] - b4[9], b4[2] - b4[10], b4[3] - b4[11], b4[4] - b4[12], b4[5] - b4[13], b4[6] - b4[14], b4[7] - b4[15]]
  return b8
end

fn q2(x: Int,step: Int) -> Int effect[Pure]
  if x < 0 - 2 * step
    0
  else
    if x < 0
      1
    else
      if x < 2 * step
        2
      else
        3
      end
    end
  end
end

fn decode2(code: Int,step: Int) -> Int effect[Pure]
  (2 * code - 3) * step
end


fn cp_init() -> Int effect[Pure]
  1250125012501250
end

fn cp_cell(b: Int, h: Int) -> Int effect[Pure]
  if h == 0
    b % 10000
  else
    if h == 1
      b / 10000 % 10000
    else
      if h == 2
        b / 100000000 % 10000
      else
        b / 1000000000000
      end
    end
  end
end

fn cp_total(b: Int) -> Int effect[Pure]
  b % 10000 + b / 10000 % 10000 + b / 100000000 % 10000 + b / 1000000000000
end

fn cp_hit(b: Int,g: Int) -> Int effect[Pure]
  if g == 0
    b / 10000 % 10000 + b / 1000000000000
  else
    if g == 1
      b / 100000000 % 10000 + b / 1000000000000
    else
      b / 10000 % 10000 + b / 100000000 % 10000
    end
  end
end

fn cp_mobile(s: Int,f: Int) -> Int effect[Pure]
  2 * s + 99 * f
end

fn cp_pred(s: Int,f: Int,g: Int) -> Int effect[Pure]
  let a = cp_hit(s,g)
  let b = cp_hit(f,g)
  let moving = cp_mobile(cp_total(s),cp_total(f))
  1000 * (a + b) + (1 + g / 2) * (moving - 2 * cp_mobile(a,b))
end

fn cp_forecast(s: Int,f: Int,g: Int) -> Int effect[Pure]
  let z = cp_total(s) + cp_total(f)
  (cp_pred(s,f,g) + z / 2) / z
end

fn cp_route(s: Int,f: Int,g: Int,reset: Int) -> Int effect[Pure]
  let p = cp_forecast(s,f,g)
  if cp_total(f) > 2000 || reset > 1300
    (p * 79 + 10550) / 100
  else
    p
  end
end


fn cp_norm(x: Int,z: Int) -> Int effect[Pure]
  1 + (9992 * x + z / 2) / z
end

fn cp_update(s: Int,f: Int,g: Int,bit: Int,k: Int) -> Int effect[Pure]
  let total = 1000 * (cp_total(s) + cp_total(f))
  let p = cp_pred(s,f,g)
  let hit = if bit == 1
    p
  else
    total - p
  end
  let z = 15 * total + 70 * hit
  let yes = 15 + 70 * bit
  let no = 100 - yes
  let m0 = cp_mobile(cp_cell(s,0),cp_cell(f,0))
  let m1 = cp_mobile(cp_cell(s,1),cp_cell(f,1))
  let m2 = cp_mobile(cp_cell(s,2),cp_cell(f,2))
  let m3 = cp_mobile(cp_cell(s,3),cp_cell(f,3))
  let w1 = if g == 1
    no
  else
    yes
  end
  let w2 = if g == 0
    no
  else
    yes
  end
  let w3 = if g == 2
    no
  else
    yes
  end
  if k == 0
    let a = cp_norm(10 * (100 * (cp_cell(s,0) + cp_cell(f,0)) - m0) * no,z)
    let b = cp_norm(10 * (100 * (cp_cell(s,1) + cp_cell(f,1)) - m1) * w1,z)
    let c = cp_norm(10 * (100 * (cp_cell(s,2) + cp_cell(f,2)) - m2) * w2,z)
    let d = cp_norm(10 * (100 * (cp_cell(s,3) + cp_cell(f,3)) - m3) * w3,z)
    a + 10000 * (b + 10000 * (c + 10000 * d))
  else
    let a = cp_norm((8 * m0 + m1 + m2) * no,z)
    let b = cp_norm((8 * m1 + m0 + m3) * w1,z)
    let c = cp_norm((8 * m2 + m0 + m3) * w2,z)
    let d = cp_norm((8 * m3 + m1 + m2) * w3,z)
    a + 10000 * (b + 10000 * (c + 10000 * d))
  end
end

# Run length capped at one: r=0 and r>=1. A reset draws a uniform bit.
# Hazard after reset 20%, continuation 8%. Marginalize prior run mass.
fn cp_reset(reset: Int,p: Int,bit: Int) -> Int effect[Pure]
  let hazard = 800 + (12 * reset + 50) / 100
  let hit = if bit == 1
    p
  else
    1000 - p
  end
  let x = hazard * 500
  let z = x + (10000 - hazard) * (150 + (7 * hit + 5) / 10)
  1 + (9998 * x + z / 2) / z
end

# Domain: four request kinds, eight pressure bands, sixteen cost bands, two permission bits.
fn addterm(a:Int,h:Int) -> Int effect[Io]
  let cell=a+8*(h%128)
  let v=get(cell,0)
  if (h/128)%2==0
    if v<127
      let _=wr(cell,v+1)
    end
  else
    if v>(0-127)
      let _=wr(cell,v-1)
    end
  end
  return 0
end
fn compress(a:Int,out:Int) -> Int effect[Io]
  let mut i=0
  while i<8
    let x=a+i*128
    let y=fwht([get(x,0),get(x+8,0),get(x+16,0),get(x+24,0),get(x+32,0),get(x+40,0),get(x+48,0),get(x+56,0),get(x+64,0),get(x+72,0),get(x+80,0),get(x+88,0),get(x+96,0),get(x+104,0),get(x+112,0),get(x+120,0)])
    let mut j=0
    let mut code=0
    while j<16
      code=code*4+q2(y[j],4)
      let _=wr(x+8*j,0)
      j=j+1
    end
    let cell=out+8*(i/2)
    if i%2==0
      let _=wr(cell,code)
    else
      # Preserve all bits using a signed high half.
      if code>=2147483648
        code=code-4294967296
      end
      let _=wr(cell,code*4294967296+get(cell,0))
    end
    i=i+1
  end
  return 0
end
fn approx(a:Int,b:Int) -> Int effect[Io]
  let mut i=0
  let mut s=0
  while i<32
    let mut x=byteget(a+i,0)
    let mut y=byteget(b+i,0)
    let mut j=0
    while j<4
      s=s+decode2(x%4,1)*decode2(y%4,1)
      x=x/4
      y=y/4
      j=j+1
    end
    i=i+1
  end
  return s
end
extern fn copy_out(p: Int, b: Bytes) -> Int effect[Io] safety[Safe] c_symbol "__real_bcopy"
fn readspan(p: Int,n: Int) -> Bytes effect[Io]
  assert n>0 && n<=2097152
  let mut chunk = b" "
  let mut buf = b""
  let mut k = n
  while k>0
    if k%2==1
      buf = bytes_concat(buf,chunk)
    end
    k = k/2
    if k>0
      chunk = bytes_concat(chunk,chunk)
    end
  end
  let dst = bytes_concat(buf,b"")
  let _ = copy_out(p,dst)
  return dst
end


extern fn closefd(fd:Int) -> Int effect[Io] safety[Safe] c_symbol "__close"
extern fn buf(n:Int,w:Int) -> Int effect[Io] safety[Safe] c_symbol "aug_std_alloc"
extern fn copytext(a:Int,p:Int,n:Int) -> Str effect[Io] safety[Safe] c_symbol "strncpy"
extern fn savebuf(p:Int,s:Str,n:Int) -> Int effect[Io] safety[Safe] c_symbol "__builtin_memcpy"
extern fn poke(p:Int,v:Int,o:Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_exchange_1"
extern fn pid() -> Int effect[Io] safety[Safe] c_symbol "getpid"
extern fn terminate(p:Int,s:Int) -> Int effect[Io] safety[Safe] c_symbol "kill"
fn stringat(p:Int,n:Int) -> Str effect[Io]
  let a=buf(n+1,1)
  let _=poke(a+n,0,0)
  return copytext(a,p,n)
end
extern fn fetch_add(p:Int,v:Int,o:Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_fetch_add_8"
extern fn c_atomic_load(p:Int,o:Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_load_8"
extern fn c_atomic_exchange(p:Int,v:Int,o:Int) -> Int effect[Io] safety[Safe] c_symbol "__atomic_exchange_8"
extern fn c_memmem(hay:Int,hlen:Int,ndl:Str,nlen:Int) -> Int effect[Io] safety[Safe] c_symbol "memmem"
fn can_skip_no_vec(size0:Int,k:Int,hd:Int,full:Int,floor:Int) -> Bool effect[Pure]
  return size0>=k && hd!=full && floor>=5760
end
fn can_skip_no_vec_exact(size0:Int,k:Int,q_words_ok:Bool,q_cnt:Int,floor:Int) -> Bool effect[Pure]
  return size0>=k && q_words_ok && q_cnt>0 && floor>=7010
end
fn can_skip_no_bonus_exact(size0:Int,k:Int,q_words_ok:Bool,q_cnt:Int,score0:Int,floor:Int) -> Bool effect[Pure]
  return size0>=k && q_words_ok && q_cnt>0 && score0+1250<=floor
end
fn can_zero_bonus_exact(q_words_ok:Bool,q_cnt:Int,vec_all:Bool,space:Str,ns_fp:Int,upkeep_fp:Int) -> Bool effect[Pure]
  return q_words_ok && q_cnt>0 && !vec_all && str_len(space)==0 && ns_fp!=upkeep_fp
end
fn can_enter_topk(size0:Int,k:Int,score0:Int,floor:Int) -> Bool effect[Pure]
  return size0<k || score0+1001250>floor
end
fn needs_exact_bonus(size0:Int,k:Int,score0:Int,floor:Int) -> Bool effect[Pure]
  return size0>=k && score0+1250<=floor
end
fn seg_has_query(path:Str,d:Int,query:Str,since:Int,segcache:Int) -> Bool effect[Io]
  let qlen=str_len(query)
  if qlen<=1 || rd(d+40)<since
    return false
  end
  let seg=rd(d)
  if seg!=rd(segcache)
    let old_a=rd(segcache+8)
    let old_n=rd(segcache+16)
    if old_n>0
      let _=release(old_a,old_n)
    end
    let file=partname(path,seg)
    let n=fs_lstat(file)[2]
    let a=mapfile(file,n)
    let _=wr(segcache,seg)
    let _=wr(segcache+8,a)
    let _=wr(segcache+16,n)
  end
  let a=rd(segcache+8)
  let n=rd(segcache+16)
  if rd(d+8)+rd(d+16)>n
    return false
  end
  return c_memmem(a+rd(d+8),rd(d+16),query,qlen)!=0
end
fn context() -> Int effect[Io]
  let c=mem(4200000)
  let table=alloc(0,544000000,3,34,-1,0)
  assert table>0
  let _=wr(c,table)
  let flags=alloc(0,33554432,3,34,-1,0)
  assert flags>0
  let _=wr(c+320,flags)
  let touched=alloc(0,4194304,3,34,-1,0)
  assert touched>0
  let _=wr(c+328,touched)
  # Shared 8-slot recall cache (65536 + 256 bytes per slot) + shared hit counter.
  # flags=33 is MAP_SHARED|MAP_ANONYMOUS.
  let sh=alloc(0,600000,3,33,-1,0)
  assert sh>0
  let _=wr(c+344,sh)
  return c
end
fn cache_slot(key:Str) -> Int effect[Pure]
  let b=utf8_bytes(key)
  if len(b)==0
    return 0
  end
  return b[0]%8
end
fn shared_cache_get(c:Int,key:Str) -> Str effect[Io]
  let sh=rd(c+344)
  let sl=cache_slot(key)
  let base=sh+4096+sl*66000
  let s1=c_atomic_load(base, 2)
  if s1==0 || s1%2==1
    return ""
  end
  let ln=c_atomic_load(base+8, 2)
  if ln<0 || ln>65528
    return ""
  end
  if !str_eq(stringat(base+16,64),key)
    return ""
  end
  let out=stringat(base+80,ln)
  let s2=c_atomic_load(base, 5)
  if s1!=s2 || str_len(out)!=ln
    return ""
  end
  let _=fetch_add(sh,1,0)
  return out
end
fn shared_cache_put(c:Int,key:Str,result:Str) -> Int effect[Io]
  let ln=str_len(result)
  if ln>65528
    return 0
  end
  let sh=rd(c+344)
  let sl=cache_slot(key)
  let base=sh+4096+sl*66000
  let lock_ptr=base+65992
  # Strict per-slot mutual exclusion across all forked workers (2 = __ATOMIC_ACQUIRE).
  if c_atomic_exchange(lock_ptr, 1, 2)!=0
    return 0
  end
  let s1=c_atomic_load(base, 2)
  if s1%2==1
    let _=c_atomic_exchange(lock_ptr, 0, 3)
    return 0
  end
  let _=c_atomic_exchange(base, s1+1, 5)
  let _=savebuf(base+16,key,64)
  let _=savebuf(base+80,result,ln)
  let _=c_atomic_exchange(base+8, ln, 3)
  let _=c_atomic_exchange(base, s1+2, 5)
  let _=c_atomic_exchange(lock_ptr, 0, 3)
  return 1
end
fn fingerprint(s:Str) -> Int effect[Pure]
  let b=utf8_bytes(s)
  let mut h=1
  let mut i=0
  while i<len(b)
    h=(h*257+b[i])%9007199254740881
    i=i+1
  end
  return h+1
end
fn maskbit(n:Int) -> Int effect[Pure]
  let mut i=0
  let mut a=1
  while i<n
    a=a*2
    i=i+1
  end
  return a
end
fn makevec(c:Int,d:Int,s:Str) -> Int effect[Io]
  let b=utf8_bytes(s)
  let mut j=0
  while j<128
    let _=wr(d+112+j,0)
    j=j+8
  end
  let mut h=1
  let mut x=0
  let mut y=0
  let mut i=0
  while i<len(b)
    if b[i]==32
      if h>1
        let _=addterm(c+1024,h)
        if d!=c+512
          let _=addterm(c+2048,h)
        end
        let cell=d+112+8*((h/64)%16)
        let mut bit=maskbit(h%63)
        if h%64==63
          bit= -9223372036854775807-1
        else
          bit=maskbit(h%64)
        end
        let _=wr(cell,rd(cell) | bit)
        x=x | (maskbit(h%62))
        y=y | (maskbit((h/67)%62))
      end
      h=1
    else
      h=(h*257+b[i])%2147483647
    end
    i=i+1
  end
  let _=wr(d+56,x)
  let _=wr(d+64,y)
  return compress(c+1024,d+72)
end
fn tag(r:Str) -> Int effect[Pure]
  if str_len(field(r,5))==0
    return 0
  end
  return fingerprint(pair(field(r,2),field(r,5)))
end
fn packrow(c:Int,d:Int,r:Str,seg:Int,off:Int) -> Int effect[Io]
  let _=wr(d,seg)
  let _=wr(d+8,off)
  let _=wr(d+16,str_len(r))
  let _=wr(d+24,fingerprint(field(r,1)))
  let _=wr(d+32,tag(r))
  let _=wr(d+40,nat(field(r,4)))
  let mut kind=0
  if str_eq(field(r,0),"forget")
    kind=1
  else if str_eq(field(r,0),"restore")
    kind=2
  end
  let _=wr(d+48,kind)
  let _=wr(d+104,fingerprint(field(r,2)))
  return makevec(c,d,field(r,9))
end
fn partname(path:Str,i:Int) -> Str effect[Pure]
  return cat(path,cat(".s",num(i)))
end
fn mapfile(path:Str,n:Int) -> Int effect[Io]
  let fd=open_read(path,657408)
  if fd<0 || filesize(fd,0,2)!=n
    return exit_code(65)
  end
  let a=alloc(0,n,1,2,fd,0)
  let _=closefd(fd)
  if a<=0
    return exit_code(65)
  end
  return a
end
fn rowat(path:Str,d:Int) -> Str effect[Io]
  let file=partname(path,rd(d))
  let n=fs_lstat(file)[2]
  let a=mapfile(file,n)
  if rd(d+8)+rd(d+16)>n
    return failstr()
  end
  let r=stringat(a+rd(d+8),rd(d+16))
  let _=release(a,n)
  return r
end
fn failstr() -> Str effect[Io]
  let _=exit_code(65)
  return ""
end
fn sealhead(sc:Str,h:Str) -> Str effect[Pure]
  return cat(sha(pair(sc,h)),cat("\n",h))
end
fn blank() -> Str effect[Pure]
  return pair("v6",pair("0",pair(genesis(),replay(""))))
end
fn stateof(h:Str) -> Str effect[Pure]
  return pair(field(h,3),pair(field(h,4),pair(field(h,5),field(h,6))))
end
fn linkhash(prev:Str,file:Str) -> Str effect[Io]
  return sha(pair(prev,pair(sha256_file(file),sha256_file(cat(file,".idx")))))
end
fn capacity(n:Int) -> Bool effect[Pure]
  return n>=0 && n<=2000000
end
fn validblock(n:Int) -> Bool effect[Pure]
  return n>0 && n<=272*128 && n%272==0
end
fn loadpart(c:Int,file:Str,pos:Int) -> Int effect[Io]
  let idx=cat(file,".idx")
  let n=fs_lstat(idx)[2]
  if !regular(file) || !regular(idx) || !validblock(n) || !capacity(pos+n/272) || fs_lstat(file)[2]<1 || fs_lstat(file)[2]>8388608
    return exit_code(65)
  end
  let a=mapfile(idx,n)
  let dst=rd(c)+272*pos
  let mut i=0
  while i<n
    let _=wr(dst+i,rd(a+i))
    i=i+8
  end
  let _=release(a,n)
  return pos+n/272
end
fn verifyhead(c:Int,path:Str,sc:Str,data:Str) -> Str effect[Io]
  let h=rest(data)
  if !str_starts_with(h,"v6|") || !str_eq(data,sealhead(sc,h))
    return ""
  end
  let key=first(data)
  if str_eq(stringat(c+128,64),key)
    return h
  end
  let _=wr(c+8,0)
  let mut root=genesis()
  let mut i=0
  let mut pos=0
  let total=nat(field(h,1))
  while i<total
    let file=partname(path,i)
    pos=loadpart(c,file,pos)
    root=linkhash(root,file)
    i=i+1
  end
  if !str_eq(root,field(h,2)) || pos!=nat(field(h,3))
    return ""
  end
  let _=savebuf(c+128,key,64)
  return h
end
fn appendblock(c:Int,path:Str,h:Str,state:Str,data:Str,crash:Bool) -> Str effect[Io]
  let seg=nat(field(h,1))
  let begin=nat(field(h,3))
  let total=nat(field(state,0))
  let n=(total-begin)*272
  if !capacity(total) || !validblock(n)
    return failstr()
  end
  let file=partname(path,seg)
  let idx=cat(file,".idx")
  let _=compress(c+2048,c+3200)
  let mut i=begin
  while i<total
    let mut j=0
    while j<32
      let _=wr(rd(c)+i*272+240+j,rd(c+3200+j))
      j=j+8
    end
    i=i+1
  end
  if crash
    assert fs_write_atomic(file,utf8_bytes(str_slice(data,0,str_len(data)/2)))
    let _=terminate(pid(),9)
    return failstr()
  end
  if !fs_write_atomic(file,utf8_bytes(data)) || !fs_write_atomic(idx,readspan(rd(c)+begin*272,n))
    return failstr()
  end
  return pair("v6",pair(num(seg+1),pair(linkhash(field(h,2),file),state)))
end
fn commit(c:Int,path:Str,sc:Str,h:Str) -> Bool effect[Io]
  let image0=sealhead(sc,h)
  if !fs_write_atomic(path,utf8_bytes(image0))
    return false
  end
  let _=wr(c+8,0)
  let _=savebuf(c+128,first(image0),64)
  return true
end

fn seen(table:Int,key:Int,flag:Int) -> Int effect[Io]
  let mut j=key%4194304
  while rd(table+8*j)!=0 && rd(table+8*j)/4!=key
    j=(j+1)%4194304
  end
  if rd(table+8*j)==0 && flag>0
    let _=wr(table+8*j,key*4+flag)
    return 0
  end
  return rd(table+8*j)%4
end
fn cachekey(sc:Str,h:Str,p:Str) -> Str effect[Pure]
  return sha(pair(sc,pair(h,p)))
end
fn cached(c:Int,key:Str) -> Bool effect[Io]
  return rd(c+8)>0 && str_eq(stringat(c+256,64),key)
end
fn refine(path:Str,d:Int,space:Str,q:Str,since:Int) -> Int effect[Io]
  let r=rowat(path,d)
  if !str_starts_with(field(r,2),space) || str_eq(field(r,2),"_upkeep") || rd(d+40)<since
    return -1
  end
  if str_len(q)>1 && str_contains(field(r,9),q)
    return 1000000
  end
  return 0
end
fn rowat_cached(path:Str,d:Int,segcache:Int) -> Str effect[Io]
  let seg=rd(d)
  if seg!=rd(segcache)
    let old_a=rd(segcache+8)
    let old_n=rd(segcache+16)
    if old_n>0
      let _=release(old_a,old_n)
    end
    let file=partname(path,seg)
    let n=fs_lstat(file)[2]
    let a=mapfile(file,n)
    let _=wr(segcache,seg)
    let _=wr(segcache+8,a)
    let _=wr(segcache+16,n)
  end
  let a=rd(segcache+8)
  let n=rd(segcache+16)
  if rd(d+8)+rd(d+16)>n
    return failstr()
  end
  return stringat(a+rd(d+8),rd(d+16))
end
fn refine_cached(path:Str,d:Int,space:Str,q:Str,since:Int,segcache:Int) -> Int effect[Io]
  if rd(d+40)<since
    return -1
  end
  let r=rowat_cached(path,d,segcache)
  if !str_starts_with(field(r,2),space) || str_eq(field(r,2),"_upkeep")
    return -1
  end
  if str_len(q)>1 && str_contains(field(r,9),q)
    return 1000000
  end
  return 0
end
fn seen_tracked(table:Int,touched:Int,tcnt_ptr:Int,key:Int,flag:Int) -> Int effect[Io]
  let mut j=key%4194304
  while rd(table+8*j)!=0 && rd(table+8*j)/4!=key
    j=(j+1)%4194304
  end
  if rd(table+8*j)==0 && flag>0
    let _=wr(table+8*j,key*4+flag)
    let tc=rd(tcnt_ptr)
    if tc<524288
      let _=wr(touched+8*tc,j)
      let _=wr(tcnt_ptr,tc+1)
    end
    return 0
  end
  return rd(table+8*j)%4
end
fn subset(c:Int,path:Str,n:Int,m:Str,p:Str) -> Str effect[Io]
  let q=c+512
  let query=words(text(p,"query"))
  let _=makevec(c,q,query)
  let since=day_start(text(p,"since"))
  let full=pop(rd(q+56))+pop(rd(q+64))
  let id=fingerprint(id_of(p))
  let read=str_eq(m,"recall")
  let mut cutoff=nat(raw(p,"as_of"))
  let until=day_start(text(p,"until"))
  if until>=0 && (cutoff<=0 || cutoff>until+86399)
    cutoff=until+86399
  end
  let mut k=recall_limit(p)
  if k<64
    k=64
  end
  let cand_cap=refine_shortlist_cap(k)
  let top=mem(8192)
  let flags=rd(c+320)
  let touched=rd(c+328)
  let tcnt_ptr=c+336
  let _=wr(tcnt_ptr,0)
  let segcache=c+352
  let _=wr(segcache,-1)
  let _=wr(segcache+8,0)
  let _=wr(segcache+16,0)
  let mut i=n
  let mut size0=0
  let mut slow=cp_init()
  let mut fast=cp_init()
  let mut reset=0
  let mut out=""
  let space=text(p,"namespace")
  let upkeep_fp=fingerprint("_upkeep")
  let key=revision_key(text(p,"content"))
  let mut group=fingerprint(pair(either(space,"notes"),key))
  if str_eq(m,"update-summary")
    group=fingerprint("_summary|summary")
  end
  let q_offs=mem(256)
  let q_masks=mem(256)
  let mut q_cnt=0
  let mut qj=112
  while qj<240
    let qm=rd(q+qj)
    if qm!=0
      let _=wr(q_offs+8*q_cnt,qj)
      let _=wr(q_masks+8*q_cnt,qm)
      q_cnt=q_cnt+1
    end
    qj=qj+8
  end
  let qb=utf8_bytes(query)
  let mut q_words_ok=true
  let mut q_word_cnt=0
  let mut qh=1
  let mut qbi=0
  while qbi<len(qb)
    if qb[qbi]==32
      if qbi>0 && qb[qbi-1]!=32
        q_word_cnt=q_word_cnt+1
        if qh<=1
          q_words_ok=false
        end
      end
      qh=1
    else
      qh=(qh*257+qb[qbi])%2147483647
    end
    qbi=qbi+1
  end
  if q_word_cnt==0
    q_words_ok=false
  end
  let mut found=false
  # 4-layer exact pruning: 1024-bit vec_any/vec_all + upper-bound 1001250 + zero-alloc memmem prefilter!
  let _=cand_cap
  while i>0
    i=i-1
    let d=rd(c)+272*i
    if !read
      if rd(d+24)==id || (!found && rd(d+32)==group && rd(d+48)==0)
        if rd(d+32)==group && rd(d+48)==0
          found=true
        end
        out=cat(cat(genesis(),cat("|",cat(rowat(path,d),"\n"))),out)
      end
    else if cutoff<=0 || rd(d+40)<=cutoff
      if rd(d+48)>0
        let _=seen_tracked(flags,touched,tcnt_ptr,rd(d+24)*2,rd(d+48))
      else if (rd(d+32)==0 || seen_tracked(flags,touched,tcnt_ptr,rd(d+32)*2+1,1)==0) && seen_tracked(flags,touched,tcnt_ptr,rd(d+24)*2,0)!=1
        let hd=pop(rd(q+56) & rd(d+56))+pop(rd(q+64) & rd(d+64))
        let mut vec_any=true
        let mut vec_all=true
        if q_cnt>0 && (hd>0 || n<=k || rd(q+56)==0)
          vec_any=false
          let mut qi=0
          while qi<q_cnt
            let off=rd(q_offs+8*qi)
            let mask=rd(q_masks+8*qi)
            let hit=rd(d+off) & mask
            if hit!=0
              vec_any=true
            end
            if hit!=mask
              vec_all=false
            end
            qi=qi+1
          end
        end
        let mut floor=0
        if size0>=k
          floor=rd(top+16*(k-1))
        end
        let mut skip_nv=(!vec_any) && (can_skip_no_vec(size0,k,hd,full,floor) || can_skip_no_vec_exact(size0,k,q_words_ok,q_cnt,floor))
        if !skip_nv && !vec_any && size0>=k && hd==full && floor>=5760 && !(q_words_ok && q_cnt>0)
          if !can_enter_topk(size0,k,5760,floor) || !seg_has_query(path,d,query,since,segcache)
            skip_nv=true
          end
        end
        if !skip_nv && (hd>0 || n<=k || rd(q+56)==0)
          let mut score0=0
          if vec_any
            let mut dist=0
            let mut mass=0
            let mut j0=112
            while j0<240
              let x=rd(q+j0)
              let y=rd(d+j0)
              dist=dist+pop(x^y)
              mass=mass+pop(x)+pop(y)
              j0=j0+8
            end
            score0=1000000*(mass-dist)/(mass+1)+approx(q+72,d+72)*4+approx(q+72,d+240)
          else
            score0=approx(q+72,d+72)*4+approx(q+72,d+240)
          end
          if (size0<k || hd==full || score0>floor) && can_enter_topk(size0,k,score0,floor)
            let mut allow_refine=true
            if !vec_all && can_skip_no_bonus_exact(size0,k,q_words_ok,q_cnt,score0,floor)
              allow_refine=false
            else if needs_exact_bonus(size0,k,score0,floor)
              allow_refine=seg_has_query(path,d,query,since,segcache)
            end
            if allow_refine
              let mut bonus=-1
              if can_zero_bonus_exact(q_words_ok,q_cnt,vec_all,space,rd(d+104),upkeep_fp)
                if rd(d+40)>=since
                  bonus=0
                end
              else
                bonus=refine_cached(path,d,space,query,since,segcache)
              end
              if bonus>=0
                let mut bit=0
                if rd(d+32)>0
                  bit=1
                end
                reset=cp_reset(reset,cp_forecast(slow,fast,0),bit)
                let a=cp_update(slow,fast,0,bit,0)
                fast=cp_update(slow,fast,0,bit,1)
                slow=a
                let score0b=score0+bonus+reset/8
                let mut j=size0
                while j>0 && rd(top+16*(j-1))<score0b
                  let _=wr(top+16*j,rd(top+16*(j-1)))
                  let _=wr(top+16*j+8,rd(top+16*(j-1)+8))
                  j=j-1
                end
                let _=wr(top+16*j,score0b)
                let _=wr(top+16*j+8,d)
                if size0<k
                  size0=size0+1
                end
              end
            end
          end
        end
      end
    end
  end
  let _=release(q_masks,256)
  let _=release(q_offs,256)
  if read
    while size0>0
      size0=size0-1
      let d=rd(top+16*size0+8)
      out=cat(out,cat(genesis(),cat("|",cat(rowat_cached(path,d,segcache),"\n"))))
    end
  end
  let old_n=rd(segcache+16)
  if old_n>0
    let _=release(rd(segcache+8),old_n)
    let _=wr(segcache+16,0)
  end
  # Clear ONLY touched slots in reusable flags table (zero 32 MB munmap/page-fault storm!).
  let mut tc=rd(tcnt_ptr)
  while tc>0
    tc=tc-1
    let slot_idx=rd(touched+8*tc)
    let _=wr(flags+8*slot_idx,0)
  end
  let _=wr(tcnt_ptr,0)
  let _=release(top,8192)
  return out
end
fn transaction(ctx:Int,path:Str,sc:Str,m:Str,p:Str) -> Str effect[Io]
  if str_eq(m,"init")
    if fs_lstat(path)[0]!=0 || !commit(ctx,path,sc,blank())
      return "65"
    end
    return "{}"
  end
  if !regular(path) || fs_lstat(path)[1]%64!=0 || fs_lstat(path)[2]>8192
    return "65"
  end
  let h=verifyhead(ctx,path,sc,str_from_bytes(fs_read_bytes(path)))
  if str_len(h)==0
    return "65"
  end
  if str_eq(m,"audit")
    return "{}"
  end
  let key=cachekey(sc,h,p)
  if str_eq(m,"recall")
    let hit=shared_cache_get(ctx,key)
    if str_len(hit)>0
      return hit
    end
  end
  let n=nat(field(h,3))
  let body=subset(ctx,path,n,m,p)
  if writing(m) || str_eq(m,"update_summary") || str_eq(m,"upkeep_done")
    let mut op=m
    let mut args=p
    if str_eq(m,"update_summary")
      op="update-summary"
    else if str_eq(m,"upkeep_done")
      op="save"
      args="{\"namespace\":\"_upkeep\",\"content\":\"done\",\"type\":\"upkeep\"}"
    end
    let plan=plan_event(body,stateof(h),op,args)
    if !str_starts_with(plan,"{") || !capacity(n+1)
      return "66"
    end
    let delta=rest(plan)
    let r=str_slice(first(rest(delta)),65,str_len(first(rest(delta))))
    let _=packrow(ctx,rd(ctx)+n*272,r,nat(field(h,1)),0)
    let next=appendblock(ctx,path,h,first(delta),cat(r,"\n"),false)
    if !commit(ctx,path,sc,next)
      return "65"
    end
    return first(plan)
  end
  let result=query_rows(body,sc,m,p)
  if str_eq(m,"recall") && str_len(result)<65528
    let _=shared_cache_put(ctx,key,result)
  end
  return result
end

fn fixture(i:Int) -> Str effect[Pure]
  let text0=cat("archive",cat(num(i)," holds sapphire atlas evidence. "))
  let mut pad="material: geographical field station observes seasonal weather and atmospheric changes. "
  if i>50000
    pad=cat(pad,cat(pad,cat(pad,pad)))
  end
  let body=cat(text0,cat(pad,cat(pad,pad)))
  return indexed(source_row("save",num(i),"atlas","fact",1700000000+i,"",encode_note(body),""))
end
fn batch(ctx:Int,path:Str,row:Str,h:Str,op:Str,addr:Int,endpos:Int) -> Str effect[Io]
  let mut pos=rd(ctx+32)
  let mut seq=nat(field(h,3))
  let mut tip=field(h,4)
  let mut stack=field(h,5)
  let mut ts=nat(field(h,6))
  let mut block=""
  let mut count=0
  while pos<endpos && count<128
    let mut r=""
    if str_eq(op,"seed") || str_eq(op,"crash")
      r=fixture(seq+1)
      pos=pos+1
    else if str_eq(op,"compact")
      r=rowat(row,addr+pos*272)
      pos=pos+1
    else
      let start0=pos
      while pos<endpos && (byteget(addr+pos,0) & 255)!=10 && pos-start0<32768
        pos=pos+1
      end
      if pos-start0>=32768
        return failstr()
      end
      if pos<endpos
        pos=pos+1
      end
      let line=stringat(addr+start0,pos-start0)
      if str_len(line)!=pos-start0 || !str_eq(str_from_bytes(utf8_bytes(line)),line)
        return failstr()
      end
      if str_eq(op,"migrate")
        r=str_slice(line,65,str_len(line)-1)
      else
        r=import_row(row,line)
      end
    end
    if str_len(r)==0 || nat(field(r,4))<ts || !capacity(seq+1)
      return failstr()
    end
    ts=nat(field(r,4))
    let _=packrow(ctx,rd(ctx)+seq*272,r,nat(field(h,1)),str_len(block))
    block=cat(block,cat(r,"\n"))
    seq=seq+1
    tip=digest(tip,seq,r)
    stack=push_leaf(stack,seq-1,tip)
    count=count+1
  end
  let _=wr(ctx+32,pos)
  let state=pair(num(seq),pair(tip,pair(stack,num(ts))))
  return appendblock(ctx,path,h,state,block,str_eq(op,"crash"))
end
fn ingest(ctx:Int,row:Str,op:Str,arg:Str) -> Int effect[Io]
  let sc=scope(row)
  let path=cat("mcp-fixture/",cat(sc,".wal"))
  if !regular(path) || fs_lstat(path)[2]>4194304
    return 65
  end
  let data=str_from_bytes(fs_read_bytes(path))
  let mut h=blank()
  let mut addr=0
  let mut total=0
  let _=wr(ctx+32,0)
  if str_eq(op,"migrate")
    let state=replay(rest(data))
    if str_len(state)==0 || !str_eq(data,image(sc,rest(data),state))
      return 65
    end
    total=fs_lstat(path)[2]
    addr=mapfile(path,total)
    let _=wr(ctx+32,65)
    if !fs_write_atomic(cat(path,".v2"),utf8_bytes(data))
      return 65
    end
  else
    h=verifyhead(ctx,path,sc,data)
    if str_len(h)==0
      return 65
    end
    if str_eq(op,"compact")
      let dest=cat(path,".compact")
      if fs_lstat(dest)[0]!=0
        return 65
      end
      let fresh=context()
      let mut packed=blank()
      let stop=nat(field(h,3))
      while rd(fresh+32)<stop
        packed=batch(fresh,dest,path,packed,op,rd(ctx),stop)
      end
      if !str_eq(stateof(packed),stateof(h)) || !commit(fresh,dest,sc,packed)
        return 65
      end
      let _=wr(fresh+128,0)
      if !str_eq(verifyhead(fresh,dest,sc,str_from_bytes(fs_read_bytes(dest))),packed)
        return 65
      end
      print_line(cat("compaction verified ",merkle(field(packed,5))))
      return 0
    end
    if str_eq(op,"jsonl")
      let st=fs_lstat(arg)
      if st[3]!=1 || st[6]!=1 || st[5]!=0 || nat(field(h,3))!=0
        return 65
      end
      total=fs_lstat(arg)[2]
      if total<1
        return 65
      end
      addr=mapfile(arg,total)
    else
      total=nat(arg)
      if !capacity(total) || total==0
        return 65
      end
    end
  end
  while rd(ctx+32)<total
    h=batch(ctx,path,row,h,op,addr,total)
  end
  if addr>0
    let _=release(addr,total)
  end
  if !commit(ctx,path,sc,h)
    return 65
  end
  print_line(cat("committed=",cat(field(h,3),cat(" root=",merkle(field(h,5))))))
  return 0
end
fn offline(ctx:Int,rows:Str,op:Str) -> Int effect[Io]
  if cli_argc()!=5
    return 64
  end
  let mut rest0=rows
  while str_len(rest0)>0
    let r=first(rest0)
    if str_eq(field(r,1),cli_arg(2)) && str_eq(field(r,2),cli_arg(3))
      let lock=cat("mcp-fixture/",cat(scope(r),".lock"))
      if fs_lstat(lock)[0]!=0 && !regular(lock)
        return 65
      end
      let fd=fs_flock_lock(lock)
      if fd<1
        return 65
      end
      let rc=ingest(ctx,r,op,cli_arg(4))
      let _=fs_flock_unlock(fd)
      return rc
    end
    rest0=rest(rest0)
  end
  return 65
end
fn import_main() -> Int effect[Io]
  return exit_code(start())
end

