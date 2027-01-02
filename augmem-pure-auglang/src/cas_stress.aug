module cas_stress
import std.http

fn c(a: Str, b: Str) -> Str effect[Pure]
  return str_concat(a, b)
end

fn tok(i: Int) -> Str effect[Pure]
  return c("0000000000000000000000000000000", format_int(i))
end

fn main() -> Int effect[Io]
  assert cli_argc() == 4
  let port = h_number(cli_arg(1), 10)
  let tidx = h_number(cli_arg(2), 10)
  let iters = h_number(cli_arg(3), 10)
  assert port > 0 && iters > 0
  let own_tag = c("TENANT_TAG_", format_int(tidx))
  let bad1 = c("TENANT_TAG_", format_int((tidx % 3) + 1))
  let bad2 = c("TENANT_TAG_", format_int(((tidx + 1) % 3) + 1))
  let hdr = c("Authorization: Bearer ", c(tok(tidx), "\r\nContent-Type: application/json\r\n"))
  let mut i = 0
  while i < iters
    let body = c("{\"id\":\"cs\",\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{\"name\":\"memory_recall\",\"arguments\":{\"query\":\"sharedkey", c(format_int(i % 4), "\",\"k\":1}}}"))
    let fd = http_client("localhost", port, 4000, "POST", "/mcp", hdr, body)
    assert fd >= 0
    let h = http_head(fd, false, 4000)
    assert str_starts_with(h, "HTTP/1.1 200")
    let a = http_text(fd, http_frame(h, false), 4000, "BAD")
    let _ = net_close(fd)
    assert !str_eq(a, "BAD") && str_starts_with(a, "{\"jsonrpc\":\"2.0\",\"id\":\"cs\",\"result\":{\"content\":[")
    assert str_contains(a, own_tag)
    assert !str_contains(a, bad1) && !str_contains(a, bad2)
    i = i + 1
  end
  print_line(c("cas_worker tidx=", c(format_int(tidx), c(" ok=", c(format_int(iters), c("/", c(format_int(iters), " torn=0 leak=0")))))))
  return exit_code(0)
end
