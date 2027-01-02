module concurrent240
import std.http

fn c(a: Str, b: Str) -> Str effect[Pure]
  return str_concat(a, b)
end

fn tok(i: Int) -> Str effect[Pure]
  return c("0000000000000000000000000000000", format_int(i))
end

fn wire2s(port: Int, tidx: Int, body: Str, sse: Bool) -> Str effect[Io]
  let mut hdr = c("Authorization: Bearer ", c(tok(tidx), "\r\nContent-Type: application/json\r\n"))
  if sse
    hdr = c(hdr, "Accept: text/event-stream\r\n")
  end
  let fd = http_client("localhost", port, 2000, "POST", "/mcp", hdr, body)
  assert fd >= 0
  let h = http_head(fd, false, 2000)
  assert str_starts_with(h, "HTTP/1.1 200")
  let a = http_text(fd, http_frame(h, false), 2000, "BAD")
  let _ = net_close(fd)
  assert !str_eq(a, "BAD") && !str_contains(a, tok(tidx))
  if sse
    assert str_eq(http_header(h, "content-type"), "text/event-stream") && str_starts_with(a, "data: ") && str_ends_with_ci(a, "\n\n")
    return str_slice(a, 6, str_len(a) - 2)
  end
  return a
end

fn call2s(port: Int, tidx: Int, m: Str, args: Str, sse: Bool) -> Str effect[Io]
  let p = c("{\"name\":\"memory_", c(m, c("\",\"arguments\":", c(args, "}"))))
  let body = c("{\"id\":\"c240\",\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":", c(p, "}"))
  let a = wire2s(port, tidx, body, sse)
  assert str_contains(a, "\"isError\":false")
  return a
end

fn quant(a: List[Int], k: Int) -> Int effect[Pure]
  let mut i = 0
  while i < len(a)
    let mut less = 0
    let mut same = 0
    let mut j = 0
    while j < len(a)
      if a[j] < a[i]
        less = less + 1
      else if a[j] == a[i]
        same = same + 1
      end
      j = j + 1
    end
    if less < k && k <= less + same
      return a[i]
    end
    i = i + 1
  end
  return 0
end

fn main() -> Int effect[Io]
  assert cli_argc() == 5
  let port = h_number(cli_arg(1), 10)
  let tidx = h_number(cli_arg(2), 10)
  let own = cli_arg(3)
  let foreign = cli_arg(4)
  assert port > 0
  let mut lat: List[Int] = []
  let mut i = 0
  let t0_all = clock_monotonic_ns()
  while i < 40
    let sse = (i % 2) == 1
    let id_num = 1 + (i * 100)
    let q = c("{\"query\":\"archive", c(format_int(10 + i), "\",\"k\":1}"))
    let t0 = clock_monotonic_ns()
    let r1 = call2s(port, tidx, "recall", q, sse)
    let dt1 = (clock_monotonic_ns() - t0) / 1000
    assert !str_contains(r1, foreign)
    if str_len(own) > 0
      assert !str_contains(r1, "foreign_secret")
    end
    lat = list_push(lat, dt1)

    let oargs = c("{\"id\":\"r", c(format_int(id_num), "\"}"))
    let t1 = clock_monotonic_ns()
    let r2 = call2s(port, tidx, "open", oargs, !sse)
    let dt2 = (clock_monotonic_ns() - t1) / 1000
    assert !str_contains(r2, foreign)
    lat = list_push(lat, dt2)
    i = i + 1
  end
  let total_ms = (clock_monotonic_ns() - t0_all) / 1000000
  let n = len(lat)
  let p50 = quant(lat, (n / 2) + 1)
  let p95 = quant(lat, ((n * 95) / 100) + 1)
  let mx = quant(lat, n)
  print_line(c("client=", c(format_int(tidx), c(" ops=80/80 foreign=0 total_ms=", c(format_int(total_ms), c(" p50_us=", c(format_int(p50), c(" p95_us=", c(format_int(p95), c(" max_us=", format_int(mx)))))))))))
  return exit_code(0)
end
